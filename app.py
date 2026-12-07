import csv
import hashlib
import io
import json
import logging
import os
import re
import secrets
import stat
import threading
import unicodedata
import uuid
from datetime import datetime, timezone
from pathlib import Path

import fitz
from flask import Flask, abort, flash, jsonify, redirect, render_template, request, send_file, session, url_for
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

import config
from database.db import get_db, init_db, utcnow
from forensic.hypothesis_engine import generate_hypotheses
from forensic.image_pipeline import detect_tools, run_analysis
from forensic.report_generator import (
    build_report,
    french_artifact_category,
    french_recorded_value,
    french_stage,
    french_status,
)
from forensic.timeline import build_timeline_data, parse_aware_timestamp

app = Flask(__name__)
IMAGE_ARTIFACT_SOURCE = "Disk image analysis"
IMAGE_ARTIFACT_LEGACY_SOURCE = "Disk image via pytsk3"
IMAGE_ARTIFACT_SOURCES = (IMAGE_ARTIFACT_SOURCE, IMAGE_ARTIFACT_LEGACY_SOURCE)
IMAGE_TIMELINE_SOURCE = "pytsk3 file-system metadata"
IMAGE_TIMELINE_SOURCE_ALIASES = ("Métadonnées du système de fichiers (pytsk3)",)
IMAGE_TIMELINE_SOURCES = (IMAGE_TIMELINE_SOURCE, *IMAGE_TIMELINE_SOURCE_ALIASES)
AUTOPSY_TIMELINE_SOURCE_PREFIX = "Autopsy CSV: "
app.config["SECRET_KEY"] = os.environ.get("FORENSIX_SECRET", secrets.token_hex(24))
app.config["MAX_CONTENT_LENGTH"] = config.MAX_CONTENT_LENGTH
app.config["UPLOAD_FOLDER"] = config.UPLOAD_FOLDER
app.jinja_env.filters["french_status"] = french_status
app.jinja_env.filters["french_stage"] = french_stage
app.jinja_env.filters["french_artifact_category"] = french_artifact_category
app.jinja_env.filters["french_recorded_value"] = french_recorded_value

for folder in (config.UPLOAD_FOLDER, config.EXPORT_FOLDER, config.REPORT_FOLDER,
               os.path.join(app.root_path, "database")):
    Path(folder).mkdir(parents=True, exist_ok=True)

init_db()
logger = logging.getLogger(__name__)


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in config.ALLOWED_EXTENSIONS


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest().upper()


def normalize_csv_header(value):
    normalized = unicodedata.normalize("NFKD", str(value or ""))
    normalized = normalized.encode("ascii", "ignore").decode("ascii").lower()
    return re.sub(r"[^a-z0-9]+", "_", normalized).strip("_")


def autopsy_timestamp_fields(value):
    raw_value = str(value or "").strip()
    if not raw_value:
        return "", "", False
    aware_timestamp = parse_aware_timestamp(raw_value)
    if aware_timestamp:
        time_value = aware_timestamp.strftime("%H:%M:%S")
        if aware_timestamp.microsecond:
            time_value += f".{aware_timestamp.microsecond:06d}"
        return (
            aware_timestamp.strftime("%Y-%m-%d"),
            time_value + " UTC",
            True,
        )
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2})?", raw_value):
        return raw_value, "", False
    try:
        parsed = datetime.fromisoformat(raw_value)
    except ValueError:
        return raw_value, "", False
    if parsed.tzinfo:
        parsed = parsed.astimezone(timezone.utc)
        time_value = parsed.strftime("%H:%M:%S")
        if parsed.microsecond:
            time_value += f".{parsed.microsecond:06d}"
        return parsed.strftime("%Y-%m-%d"), time_value + " UTC", True
    return parsed.date().isoformat(), parsed.time().isoformat(), False


def store_uploaded_evidence(file, investigation_id):
    if not file or not file.filename:
        raise ValueError("Sélectionnez un fichier.")
    if not allowed_file(file.filename):
        raise ValueError("Extension de fichier non autorisée.")
    filename = secure_filename(file.filename)
    if not filename:
        raise ValueError("Le nom du fichier est invalide.")
    destination = Path(config.UPLOAD_FOLDER) / (
        f"{investigation_id}_{secrets.token_hex(8)}_{filename}"
    )
    file.save(destination)
    return filename, destination, destination.stat().st_size, sha256_file(destination)


def ingest_supporting_file(conn, path, original_filename, investigation_id):
    extension = path.suffix.lower()
    notes = []
    records_added = 0
    page_count = None
    max_parse_size = 50 * 1024 * 1024
    if path.stat().st_size > max_parse_size:
        return ("Enregistré; analyse automatique ignorée en raison de la taille.",
                [f"Le document dépasse la limite d'analyse de {max_parse_size // (1024 * 1024)} Mo."], None)

    if extension in {".sha256", ".hash", ".txt"}:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
        hash_entries = re.findall(
            r"(?im)^[ \t]*([a-f0-9]{64})(?:[ \t*]+([^\r\n]+))?[ \t]*$", text
        )
        explicitly_referenced = extension in {".sha256", ".hash"} or bool(
            re.search(r"(?i)(reference|référence|instructor|expected|provided).{0,80}sha-?256", text)
        )
        image = conn.execute(
            "SELECT * FROM image_sources WHERE investigation_id=? ORDER BY id DESC LIMIT 1",
            (investigation_id,),
        ).fetchone()
        if hash_entries and explicitly_referenced:
            named_entries = [(digest, name.strip().lstrip("*").strip()) for digest, name in hash_entries if name]
            candidates = hash_entries
            if named_entries and image:
                target_name = Path(image["original_filename"]).name.casefold()
                candidates = [
                    (digest, name) for digest, name in named_entries
                    if name.replace("\\", "/").rsplit("/", 1)[-1].casefold() == target_name
                ]
                if not candidates:
                    notes.append("Le fichier de référence désigne une autre image; aucune comparaison n'a été effectuée.")
            if candidates and image and image["sha256"]:
                references = {digest.upper() for digest, _ in candidates}
                if len(references) != 1:
                    notes.append("Plusieurs empreintes de référence différentes correspondent; aucune comparaison n'a été effectuée.")
                    return "Enregistré; référence ambiguë.", notes, page_count
                reference = references.pop()
                status = "MATCH" if reference == image["sha256"] else "MISMATCH"
                conn.execute(
                    """INSERT INTO integrity_checks(investigation_id,evidence_id,original_filename,
                    stored_filename,file_size,calculated_sha256,reference_sha256,reference_source,
                    comparison_status,verification_date,investigator_name)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (investigation_id, "EV-001", image["original_filename"], image["stored_filename"],
                     image["file_size"], image["sha256"], reference, original_filename,
                     status, utcnow(), "FORENSIX external reference import"),
                )
                records_added += 1
                notes.append(f"Empreinte SHA-256 externe comparée à l'image importée : {status}.")
            elif candidates:
                notes.append("Une empreinte de référence a été détectée, mais aucune empreinte calculée de l'image n'est disponible.")
        elif hash_entries:
            notes.append("Une valeur ressemblant à une empreinte a été trouvée, mais ce fichier ne la désigne pas explicitement comme référence.")
        else:
            notes.append("Aucune valeur SHA-256 autonome de 64 caractères n'a été reconnue.")

    if extension == ".csv":
        with path.open("r", encoding="utf-8-sig", newline="") as source:
            reader = csv.DictReader(source)
            header_map = {
                normalize_csv_header(name): name
                for name in (reader.fieldnames or [])
                if normalize_csv_header(name)
            }
            headers = set(header_map)
            network_required = {"timestamp", "source_ip", "destination_ip"}
            normalized_aliases = {
                "time": "timestamp", "datetime": "timestamp", "date_time": "timestamp",
                "src_ip": "source_ip", "source": "source_ip", "src": "source_ip",
                "dst_ip": "destination_ip", "destination": "destination_ip", "dst": "destination_ip",
                "proto": "protocol", "dst_port": "port", "destination_port": "port",
                "hostname": "domain", "url": "domain",
            }
            normalized_headers = {normalized_aliases.get(name, name) for name in headers}
            if network_required.issubset(normalized_headers):
                skipped_rows = 0
                for raw_row in reader:
                    row = {
                        normalized_aliases.get(str(key or "").strip().lower().replace(" ", "_"),
                                               str(key or "").strip().lower().replace(" ", "_")): value
                        for key, value in raw_row.items()
                    }
                    if not all(row.get(field) for field in network_required):
                        skipped_rows += 1
                        continue
                    conn.execute(
                        """INSERT INTO network_events(investigation_id,timestamp,source_ip,destination_ip,
                        protocol,port,domain,connection_info,source_page) VALUES(?,?,?,?,?,?,?,?,?)""",
                        (investigation_id, row.get("timestamp"), row.get("source_ip"),
                         row.get("destination_ip"), row.get("protocol"), row.get("port"),
                         row.get("domain"), row.get("connection_info") or row.get("info"),
                         original_filename),
                    )
                    records_added += 1
                notes.append(
                    f"{records_added} événement(s) réseau importé(s) depuis les colonnes CSV reconnues; "
                    f"{skipped_rows} ligne(s) incomplète(s) ignorée(s)."
                )
            else:
                timestamp_header = next(
                    (header_map[name] for name in (
                        "timestamp", "date_time", "datetime", "event_timestamp",
                        "date_time_utc", "timestamp_utc",
                    ) if name in header_map),
                    None,
                )
                date_header = next(
                    (header_map[name] for name in ("date", "event_date") if name in header_map),
                    None,
                )
                time_header = next(
                    (header_map[name] for name in ("time", "event_time", "time_of_day")
                     if name in header_map),
                    None,
                )
                if not timestamp_header and date_header and not time_header and "event_time" in header_map:
                    time_header = header_map["event_time"]
                if not timestamp_header and time_header and not date_header:
                    timestamp_header = time_header

                path_header = next(
                    (header_map[name] for name in (
                        "path", "file_path", "full_path", "artifact_path",
                        "file_name", "filename", "source_path",
                    ) if name in header_map),
                    None,
                )
                event_header = next(
                    (header_map[name] for name in (
                        "artifact", "artifact_name", "event", "event_name",
                        "event_type", "artifact_type", "activity", "name",
                        "description", "event_description",
                    ) if name in header_map),
                    None,
                )
                event_type_header = next(
                    (header_map[name] for name in (
                        "event_type", "artifact_type", "type", "category", "event_category",
                    ) if name in header_map),
                    None,
                )
                description_header = next(
                    (header_map[name] for name in (
                        "description", "event_description", "details", "comment",
                    ) if name in header_map),
                    None,
                )
                source_header = next(
                    (header_map[name] for name in ("data_source", "source_name", "source") if name in header_map),
                    None,
                )
                timezone_header = next(
                    (header_map[name] for name in ("timezone", "time_zone", "tz") if name in header_map),
                    None,
                )
                is_autopsy_timeline = (
                    bool(timestamp_header or (date_header and time_header))
                    and bool(path_header or event_header)
                )

                if is_autopsy_timeline:
                    skipped_rows = 0
                    unplaced_timestamps = 0
                    for row in reader:
                        if timestamp_header:
                            raw_timestamp = str(row.get(timestamp_header) or "").strip()
                        else:
                            raw_date = str(row.get(date_header) or "").strip()
                            raw_time = str(row.get(time_header) or "").strip()
                            raw_timestamp = " ".join(value for value in (raw_date, raw_time) if value)
                        timezone_value = str(row.get(timezone_header) or "").strip() if timezone_header else ""
                        if raw_timestamp and timezone_value and not parse_aware_timestamp(raw_timestamp):
                            raw_timestamp = f"{raw_timestamp} {timezone_value}".strip()
                        if not raw_timestamp:
                            skipped_rows += 1
                            continue

                        event_path = str(row.get(path_header) or "").strip() if path_header else ""
                        event_label = str(row.get(event_header) or "").strip() if event_header else ""
                        description = (
                            str(row.get(description_header) or "").strip()
                            if description_header else ""
                        )
                        if not event_path and not event_label and not description:
                            skipped_rows += 1
                            continue
                        event_type = (
                            str(row.get(event_type_header) or "").strip()
                            if event_type_header else ""
                        )
                        event_type = event_type or None
                        timestamp_is_aware = parse_aware_timestamp(raw_timestamp) is not None
                        event_date, event_time, _ = autopsy_timestamp_fields(raw_timestamp)
                        if not timestamp_is_aware:
                            unplaced_timestamps += 1

                        details = []
                        if description and description not in {event_path, event_label}:
                            details.append(description)
                        if source_header:
                            data_source = str(row.get(source_header) or "").strip()
                            if data_source:
                                details.append(f"Source indiquée par Autopsy : {data_source}")
                        conn.execute(
                            """INSERT INTO timeline_events(investigation_id,event_date,event_time,
                            artefact,event_type,event_source,interpretation,timestamp_category,source_page)
                            VALUES(?,?,?,?,?,?,?,?,?)""",
                            (investigation_id, event_date, event_time,
                             event_path or event_label or description, event_type,
                             f"{AUTOPSY_TIMELINE_SOURCE_PREFIX}{original_filename}",
                             " · ".join(details) or None,
                             event_type or "Type d'événement non fourni dans le CSV",
                             original_filename),
                        )
                        records_added += 1
                    notes.append(
                        f"{records_added} événement(s) importé(s) depuis le CSV Autopsy; "
                        f"{skipped_rows} ligne(s) incomplète(s) ignorée(s)."
                    )
                    if unplaced_timestamps:
                        notes.append(
                            f"{unplaced_timestamps} horodatage(s) sans fuseau explicite ou non normalisable "
                            "sont conservés avec leur valeur source mais non placés sur l'axe."
                        )
                else:
                    hash_key = next(
                        (name for name in ("sha256", "hash", "md5_sha256") if name in header_map), None
                    )
                    hash_column = header_map.get(hash_key) if hash_key else None
                    if hash_column:
                        for row in reader:
                            value = str(row.get(hash_column) or "").strip().upper()
                            if re.fullmatch(r"[A-F0-9]{64}", value):
                                label_column = header_map.get("label") or header_map.get("filename")
                                conn.execute(
                                    """INSERT INTO whitelist_entries(investigation_id,sha256,label,source_filename,created_at)
                                    VALUES(?,?,?,?,?)""",
                                    (investigation_id, value, row.get(label_column) if label_column else None,
                                     original_filename, utcnow()),
                                )
                                records_added += 1
                        notes.append(f"{records_added} empreinte(s) SHA-256 de liste blanche importée(s).")
                    else:
                        notes.append("Les en-têtes CSV ne correspondent ni aux champs réseau reconnus, ni aux événements Autopsy, ni à une liste blanche SHA-256.")

    if extension == ".json":
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
        network_rows = payload.get("network_events", []) if isinstance(payload, dict) else []
        if isinstance(payload, list) and payload and all(isinstance(item, dict) for item in payload):
            network_rows = payload
        if isinstance(network_rows, list) and network_rows:
            skipped_rows = 0
            for item in network_rows:
                if not isinstance(item, dict):
                    skipped_rows += 1
                    continue
                timestamp = item.get("timestamp") or item.get("time")
                source_ip = item.get("source_ip") or item.get("src_ip")
                destination_ip = item.get("destination_ip") or item.get("dst_ip")
                if not timestamp or not source_ip or not destination_ip:
                    skipped_rows += 1
                    continue
                conn.execute(
                    """INSERT INTO network_events(investigation_id,timestamp,source_ip,destination_ip,
                    protocol,port,domain,connection_info,source_page) VALUES(?,?,?,?,?,?,?,?,?)""",
                    (investigation_id, timestamp, source_ip, destination_ip,
                     item.get("protocol"), item.get("port"), item.get("domain"),
                     item.get("connection_info"), original_filename),
                )
                records_added += 1
            notes.append(f"{records_added} événement(s) réseau importé(s) depuis JSON; {skipped_rows} ligne(s) incomplète(s) ignorée(s).")
        elif network_rows:
            notes.append("La valeur JSON network_events doit être un tableau; aucun enregistrement n'a été importé.")
        else:
            notes.append("Aucun tableau network_events reconnu n'a été trouvé dans le document JSON.")

    if extension == ".pdf":
        with fitz.open(path) as document:
            text = "\n".join(page.get_text() for page in document)
            page_count = document.page_count
        reference_match = re.search(
            r"(?is)(reference|référence|instructor|expected|provided).{0,120}?"
            r"(?:sha[\s-]*256)?\s*[:=]?\s*([a-f0-9]{64})",
            text,
        )
        if reference_match:
            reference = reference_match.group(2).upper()
            image = conn.execute(
                "SELECT * FROM image_sources WHERE investigation_id=? ORDER BY id DESC LIMIT 1",
                (investigation_id,),
            ).fetchone()
            if image and image["sha256"]:
                status = "MATCH" if reference == image["sha256"] else "MISMATCH"
                conn.execute(
                    """INSERT INTO integrity_checks(investigation_id,evidence_id,original_filename,
                    stored_filename,file_size,calculated_sha256,reference_sha256,reference_source,
                    comparison_status,verification_date,investigator_name)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (investigation_id, "EV-001", image["original_filename"], image["stored_filename"],
                     image["file_size"], image["sha256"], reference, original_filename,
                     status, utcnow(), "FORENSIX external reference import"),
                )
                records_added += 1
                notes.append(f"Empreinte de référence SHA-256 explicitement identifiée et comparée à l'image : {status}.")
            else:
                notes.append("Une empreinte de référence SHA-256 a été détectée; l'empreinte de l'image n'est pas encore calculée.")
        else:
            notes.append("Le PDF est conservé comme document complémentaire; aucune empreinte de référence explicitement identifiée n'a été trouvée.")
        if page_count:
            notes.append(f"Nombre de pages du PDF : {page_count}.")

    return ("Analysé" if records_added else "Enregistré; aucune donnée structurée correspondante trouvée."), notes, page_count


@app.before_request
def require_login():
    if request.endpoint in {"login", "static"}:
        return
    if "investigator" not in session:
        return redirect(url_for("login"))


def audit(action, details="", investigation_id=None):
    conn = get_db()
    conn.execute(
        "INSERT INTO audit_logs(investigation_id,investigator_name,action,details,ip_address,created_at)"
        " VALUES(?,?,?,?,?,?)",
        (investigation_id, session.get("investigator"), action, details,
         request.remote_addr, utcnow()),
    )
    conn.commit()
    conn.close()


def current_investigation_id(conn=None):
    owns_connection = conn is None
    conn = conn or get_db()
    chosen = session.get("investigation_id")
    if chosen and conn.execute("SELECT 1 FROM investigations WHERE id=?", (chosen,)).fetchone():
        if owns_connection:
            conn.close()
        return chosen
    row = conn.execute("SELECT id FROM investigations ORDER BY created_at DESC LIMIT 1").fetchone()
    if owns_connection:
        conn.close()
    if row:
        session["investigation_id"] = row["id"]
        return row["id"]
    return None


def get_job(job_id):
    conn = get_db()
    job = conn.execute(
        "SELECT * FROM analysis_jobs WHERE id=? AND investigation_id=?",
        (job_id, current_investigation_id(conn)),
    ).fetchone()
    conn.close()
    return job


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        conn = get_db()
        investigator = conn.execute(
            "SELECT * FROM investigators WHERE username=?", (request.form.get("username"),)
        ).fetchone()
        conn.close()
        if investigator and check_password_hash(investigator["password_hash"], request.form.get("password", "")):
            session["investigator"] = investigator["name"]
            session["username"] = investigator["username"]
            session["role"] = investigator["role"]
            session.pop("investigation_id", None)
            return redirect(url_for("dashboard"))
        flash("Identifiants invalides.", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/investigations/new", methods=["GET", "POST"])
def new_investigation():
    if request.method == "GET":
        return render_template("new_investigation.html", tools=detect_tools())

    image = request.files.get("image")
    if not image or not image.filename:
        flash("Sélectionnez une image forensic E01 ou RAW.", "warning")
        return redirect(url_for("new_investigation"))
    original_name = secure_filename(image.filename)
    if not original_name:
        flash("Nom de fichier invalide.", "danger")
        return redirect(url_for("new_investigation"))
    extension = Path(original_name).suffix.lower()
    if extension not in {".e01", ".raw", ".dd", ".img"}:
        flash("Formats pris en charge : E01, RAW, DD et IMG.", "danger")
        return redirect(url_for("new_investigation"))

    investigation_id = f"DF-{datetime.now(timezone.utc):%Y%m%d}-{secrets.token_hex(3).upper()}"
    job_id = uuid.uuid4().hex
    case_folder = Path(config.UPLOAD_FOLDER) / "cases" / investigation_id
    case_folder.mkdir(parents=True, exist_ok=False)
    stored_name = f"original_{secrets.token_hex(8)}_{original_name}"
    image_path = case_folder / stored_name
    try:
        image.save(image_path)
    except OSError:
        logger.exception("Could not save uploaded image for case %s", investigation_id)
        flash("Échec de l'enregistrement de l'image. Vérifiez l'espace disponible et les autorisations.", "danger")
        return redirect(url_for("new_investigation"))

    size = image_path.stat().st_size
    image_format = "E01" if extension == ".e01" else "RAW"
    try:
        image_path.chmod(stat.S_IREAD)
    except OSError:
        logger.exception("Could not mark uploaded image read-only: %s", image_path)
        flash("Impossible de protéger l'image en lecture seule. Importation interrompue; vérifiez les autorisations du système de fichiers.", "danger")
        return redirect(url_for("new_investigation"))
    conn = get_db()
    now = utcnow()
    conn.execute(
        """INSERT INTO investigations(id,title,description,status,investigator_name,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?)""",
        (investigation_id, f"Forensic case {investigation_id}",
         "Analyse automatique de l'image en attente.", "processing", session.get("investigator"), now, now),
    )
    conn.execute(
        """INSERT INTO image_sources(investigation_id,original_filename,stored_filename,image_format,
        file_size,uploaded_at) VALUES(?,?,?,?,?,?)""",
        (investigation_id, original_name,
         str(image_path.relative_to(config.UPLOAD_FOLDER)), image_format, size, now),
    )
    conn.execute(
        """INSERT INTO evidence(investigation_id,evidence_id,evidence_name,evidence_type,source,file_format,
        acquisition_status,description,original_filename,file_size,created_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (investigation_id, "EV-001", original_name, "Forensic disk image",
         "Investigator upload", image_format,
         "Existing forensic image imported; no physical acquisition performed.",
         "Image originale importée. Traitement en lecture seule.",
         original_name, size, now),
    )
    conn.execute(
        """INSERT INTO analysis_jobs(id,investigation_id,status,progress,stage,message,tools_json,created_at)
        VALUES(?,?, 'queued',0,'queued','Dans la file de traitement',?,?)""",
        (job_id, investigation_id, json.dumps(detect_tools()), now),
    )
    conn.commit()
    conn.close()

    session["investigation_id"] = investigation_id
    audit("New forensic image uploaded", original_name, investigation_id)
    worker = threading.Thread(
        target=run_analysis,
        args=(job_id, investigation_id, image_path),
        name=f"forensix-{job_id[:8]}",
        daemon=True,
    )
    worker.start()
    return redirect(url_for("analysis_job_page", job_id=job_id))


@app.route("/jobs/<job_id>")
def analysis_job_page(job_id):
    job = get_job(job_id)
    if not job:
        abort(404)
    return render_template("analysis_job.html", job=job)


@app.route("/jobs/<job_id>/status")
def analysis_job_status(job_id):
    job = get_job(job_id)
    if not job:
        abort(404)
    conn = get_db()
    pipeline = conn.execute(
        """SELECT result FROM analysis_results
        WHERE investigation_id=? AND section='Pipeline' ORDER BY id DESC LIMIT 1""",
        (job["investigation_id"],),
    ).fetchone()
    conn.close()
    pipeline_result = json.loads(pipeline["result"] or "{}") if pipeline else {}
    return jsonify({
        "job_id": job["id"],
        "investigation_id": job["investigation_id"],
        "status": job["status"],
        "progress": job["progress"],
        "stage": job["stage"],
        "message": job["message"],
        "error": job["error"],
        "tools": json.loads(job["tools_json"] or "{}"),
        "result": json.loads(job["result_json"] or "{}"),
        "warnings": pipeline_result.get("warnings", []),
    })


@app.route("/cases/<investigation_id>/select")
def select_investigation(investigation_id):
    conn = get_db()
    exists = conn.execute("SELECT 1 FROM investigations WHERE id=?", (investigation_id,)).fetchone()
    conn.close()
    if not exists:
        abort(404)
    session["investigation_id"] = investigation_id
    return redirect(url_for("dashboard"))


@app.route("/")
def dashboard():
    conn = get_db()
    investigation_id = current_investigation_id(conn)
    cases = conn.execute(
        """SELECT i.id,i.title,i.status,i.created_at,j.progress,j.stage,j.message,j.id AS job_id
        FROM investigations i LEFT JOIN analysis_jobs j ON j.id=(
            SELECT aj.id FROM analysis_jobs aj WHERE aj.investigation_id=i.id ORDER BY aj.created_at DESC LIMIT 1)
        ORDER BY i.created_at DESC"""
    ).fetchall()
    current_job = conn.execute(
        "SELECT * FROM analysis_jobs WHERE investigation_id=? ORDER BY created_at DESC LIMIT 1",
        (investigation_id,),
    ).fetchone() if investigation_id else None
    if not investigation_id:
        conn.close()
        return render_template("dashboard.html", stats={"investigations": 0, "evidence": 0,
                               "artefacts": 0, "events": 0}, integrity=None,
                               user_accounts=[], recent=[], investigation_id=None,
                               cases=cases, current_job=None, tools=detect_tools())
    stats = {
        "investigations": conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0],
        "evidence": conn.execute("SELECT COUNT(*) FROM evidence WHERE investigation_id=?", (investigation_id,)).fetchone()[0],
        "artefacts": conn.execute(
            "SELECT COUNT(*) FROM artefacts WHERE investigation_id=? AND source IN (?,?)",
            (investigation_id, *IMAGE_ARTIFACT_SOURCES),
        ).fetchone()[0],
        "events": conn.execute(
            "SELECT COUNT(*) FROM timeline_events WHERE investigation_id=? AND event_source IN (?,?)",
            (investigation_id, *IMAGE_TIMELINE_SOURCES),
        ).fetchone()[0],
    }
    integrity = conn.execute(
        "SELECT comparison_status FROM integrity_checks WHERE investigation_id=? ORDER BY id DESC LIMIT 1",
        (investigation_id,),
    ).fetchone()
    user_accounts = conn.execute(
        "SELECT * FROM user_accounts WHERE investigation_id=?", (investigation_id,)
    ).fetchall()
    recent = conn.execute(
        "SELECT * FROM audit_logs WHERE investigation_id=? ORDER BY id DESC LIMIT 8",
        (investigation_id,),
    ).fetchall()
    conn.close()
    return render_template("dashboard.html", stats=stats, integrity=integrity,
                           user_accounts=user_accounts, recent=recent,
                           investigation_id=investigation_id, cases=cases,
                           current_job=current_job, tools=detect_tools())


@app.route("/incident")
def incident():
    conn = get_db()
    investigation_id = current_investigation_id(conn)
    rows = conn.execute(
        "SELECT * FROM incidents WHERE investigation_id=? ORDER BY id DESC", (investigation_id,)
    ).fetchall()
    image = conn.execute(
        "SELECT * FROM image_sources WHERE investigation_id=?", (investigation_id,)
    ).fetchone()
    job = conn.execute(
        "SELECT * FROM analysis_jobs WHERE investigation_id=? ORDER BY created_at DESC LIMIT 1",
        (investigation_id,),
    ).fetchone()
    conn.close()
    return render_template("incident.html", incidents=rows, image=image, job=job)


@app.route("/identification")
def identification():
    conn = get_db()
    inv = current_investigation_id(conn)
    image = conn.execute(
        "SELECT * FROM image_sources WHERE investigation_id=?", (inv,)
    ).fetchone()
    image_source_name = Path(image["stored_filename"]).name if image else ""
    system = conn.execute(
        "SELECT * FROM system_information WHERE investigation_id=? AND source_page=?",
        (inv, image_source_name),
    ).fetchone()
    users = conn.execute(
        "SELECT * FROM user_accounts WHERE investigation_id=? AND source_page=? ORDER BY id",
        (inv, image_source_name),
    ).fetchall()
    evidence = conn.execute("SELECT * FROM evidence WHERE investigation_id=?", (inv,)).fetchall()
    image_metadata = conn.execute(
        """SELECT result FROM analysis_results WHERE investigation_id=? AND section='Identification'
        ORDER BY id DESC LIMIT 1""", (inv,)
    ).fetchone()
    job = conn.execute(
        "SELECT * FROM analysis_jobs WHERE investigation_id=? ORDER BY created_at DESC LIMIT 1", (inv,)
    ).fetchone()
    file_count = conn.execute(
        "SELECT COUNT(*) FROM artefacts WHERE investigation_id=? AND source IN (?,?)",
        (inv, *IMAGE_ARTIFACT_SOURCES),
    ).fetchone()[0]
    metadata_count = conn.execute(
        "SELECT COUNT(*) FROM timeline_events WHERE investigation_id=? AND event_source IN (?,?)",
        (inv, *IMAGE_TIMELINE_SOURCES),
    ).fetchone()[0]
    disk = json.loads(image_metadata["result"]) if image_metadata else {}
    conn.close()
    partitions = disk.get("partitions") or []
    filesystem_types = sorted({
        item.get("filesystem") for item in partitions
        if item.get("filesystem") and item["filesystem"] != "UNKNOWN"
    })
    stats = {
        "files": file_count,
        "partitions": len(partitions),
        "filesystems": len(filesystem_types),
        "metadata": metadata_count,
        "filesystem_types": filesystem_types,
    }
    return render_template("identification.html", system=system, users=users, evidence=evidence,
                           image_source=image, disk=disk, job=job, stats=stats)


@app.route("/preservation")
def preservation():
    conn = get_db()
    inv = current_investigation_id(conn)
    custody = conn.execute(
        "SELECT * FROM custody_records WHERE investigation_id=? ORDER BY event_time,id", (inv,)
    ).fetchall()
    checks = conn.execute(
        "SELECT * FROM integrity_checks WHERE investigation_id=? ORDER BY id DESC", (inv,)
    ).fetchall()
    evidence_count = conn.execute(
        "SELECT COUNT(*) FROM evidence WHERE investigation_id=?", (inv,)
    ).fetchone()[0]
    stats = {
        "evidence": evidence_count,
        "calculations": conn.execute(
            "SELECT COUNT(*) FROM integrity_checks WHERE investigation_id=? AND calculated_sha256 IS NOT NULL",
            (inv,),
        ).fetchone()[0],
        "verified": conn.execute(
            "SELECT COUNT(*) FROM integrity_checks WHERE investigation_id=? AND comparison_status='MATCH'",
            (inv,),
        ).fetchone()[0],
        "pending": conn.execute(
            "SELECT COUNT(*) FROM integrity_checks WHERE investigation_id=? "
            "AND comparison_status='REFERENCE NOT AVAILABLE'",
            (inv,),
        ).fetchone()[0],
    }
    lifecycle_events = {}
    for event_type in ("collection", "reception", "transfer", "preservation", "integrity", "storage"):
        lifecycle_events[event_type] = [
            dict(row) for row in custody if row["event_type"] == event_type
        ]
    for row in checks:
        if row["calculated_sha256"]:
            lifecycle_events["integrity"].append(dict(row))
    integrity_details = [dict(row) for row in checks]
    legacy_custody = [dict(row) for row in custody if not row["event_type"]]
    sums_excluded = sum(
        1 for row in checks if row["calculated_sha256"] and not row["stored_filename"]
    )
    image = conn.execute("SELECT * FROM image_sources WHERE investigation_id=?", (inv,)).fetchone()
    job = conn.execute(
        "SELECT status FROM analysis_jobs WHERE investigation_id=? ORDER BY created_at DESC LIMIT 1",
        (inv,),
    ).fetchone()
    evidence = conn.execute(
        "SELECT * FROM evidence WHERE investigation_id=? ORDER BY id LIMIT 1", (inv,)
    ).fetchone()
    conn.close()
    return render_template(
        "preservation.html",
        custody=custody,
        checks=checks,
        stats=stats,
        lifecycle_events=lifecycle_events,
        integrity_details=integrity_details,
        legacy_custody=legacy_custody,
        sums_excluded=sums_excluded,
        image=image,
        evidence=evidence,
        evidence_id=evidence["evidence_id"] if evidence else "EV-001",
        processing_completed=bool(job and job["status"].startswith("completed")),
    )


@app.route("/acquisition")
def acquisition():
    conn = get_db()
    inv = current_investigation_id(conn)
    rows = conn.execute(
        "SELECT * FROM acquisitions WHERE investigation_id=? ORDER BY id DESC", (inv,)
    ).fetchall()
    image = conn.execute("SELECT * FROM image_sources WHERE investigation_id=?", (inv,)).fetchone()
    job = conn.execute(
        "SELECT * FROM analysis_jobs WHERE investigation_id=? ORDER BY created_at DESC LIMIT 1", (inv,)
    ).fetchone()
    latest_result = conn.execute(
        """SELECT result FROM analysis_results WHERE investigation_id=? AND section='Pipeline'
        ORDER BY id DESC LIMIT 1""", (inv,)
    ).fetchone()
    conn.close()
    result = json.loads(job["result_json"] or "{}") if job else {}
    partitions = result.get("partitions", [])
    filesystems = sorted({
        item.get("filesystem") for item in partitions
        if item.get("filesystem") and item["filesystem"] != "UNKNOWN"
    })
    warnings = result.get("warnings", result.get("notes", []))
    if latest_result:
        run = json.loads(latest_result["result"] or "{}")
        warnings = run.get("warnings", warnings)
    duration_seconds = None
    if job and job["started_at"] and job["finished_at"]:
        start = datetime.fromisoformat(job["started_at"])
        end = datetime.fromisoformat(job["finished_at"])
        duration_seconds = max(0, (end - start).total_seconds())
    return render_template(
        "acquisition.html", acquisitions=rows, image=image, job=job,
        result=result, partitions=partitions, filesystems=filesystems,
        warnings=warnings, duration_seconds=duration_seconds,
    )


@app.route("/analysis")
def analysis():
    conn = get_db()
    inv = current_investigation_id(conn)
    artefacts = conn.execute(
        "SELECT * FROM artefacts WHERE investigation_id=? AND source IN (?,?) ORDER BY id DESC LIMIT 300",
        (inv, *IMAGE_ARTIFACT_SOURCES),
    ).fetchall()
    artifact_total = conn.execute(
        "SELECT COUNT(*) FROM artefacts WHERE investigation_id=? AND source IN (?,?)",
        (inv, *IMAGE_ARTIFACT_SOURCES),
    ).fetchone()[0]
    whitelist_total = conn.execute(
        "SELECT COUNT(*) FROM whitelist_entries WHERE investigation_id=?", (inv,)
    ).fetchone()[0]
    distribution = conn.execute(
        """SELECT category,COUNT(*) AS count FROM artefacts
        WHERE investigation_id=? AND source IN (?,?) GROUP BY category ORDER BY count DESC""",
        (inv, *IMAGE_ARTIFACT_SOURCES),
    ).fetchall()
    file_types = conn.execute(
        """SELECT file_type,COUNT(*) AS count FROM artefacts
        WHERE investigation_id=? AND source IN (?,?) GROUP BY file_type ORDER BY count DESC""",
        (inv, *IMAGE_ARTIFACT_SOURCES),
    ).fetchall()
    job = conn.execute(
        "SELECT * FROM analysis_jobs WHERE investigation_id=? ORDER BY created_at DESC LIMIT 1", (inv,)
    ).fetchone()
    tools = json.loads(job["tools_json"] or "{}") if job else {}
    job_result = json.loads(job["result_json"] or "{}") if job else {}
    filesystem_analysis = job_result.get("filesystem_analysis") or {}
    category_counts = {row["category"] or "Unclassified": row["count"] for row in distribution}
    activity = {
        "browser_databases": sum(count for category, count in category_counts.items()
                                 if category.startswith("Browser database")),
        "prefetch_files": sum(count for category, count in category_counts.items()
                              if category.startswith("Prefetch")),
        "registry_hives": sum(count for category, count in category_counts.items()
                              if category.startswith("Registry hive")),
        "persistence_paths": sum(count for category, count in category_counts.items()
                                  if category.startswith("Potential persistence")),
        "unallocated_metadata": conn.execute(
            """SELECT COUNT(*) FROM artefacts WHERE investigation_id=? AND source IN (?,?)
            AND lower(evidence_status) LIKE '%unallocated%'""",
            (inv, *IMAGE_ARTIFACT_SOURCES),
        ).fetchone()[0],
        "profiles_observed": conn.execute(
            """SELECT COUNT(*) FROM user_accounts WHERE investigation_id=?
            AND account_type LIKE 'Profile directory observed%'""",
            (inv,),
        ).fetchone()[0],
        "downloads": "Parseur indisponible",
        "execution": "Aucune donnée de parseur d'exécution",
        "suspicious_classification": "Non effectuée",
    }
    hypothesis_artifacts = conn.execute(
        """SELECT * FROM artefacts WHERE investigation_id=? AND source IN (?,?) AND
        (category IN ('Browser database (file presence)','Prefetch (file presence)',
        'Registry hive (file presence)','Potential persistence location (file presence)',
        'Recycle Bin (file presence)') OR lower(evidence_status) LIKE '%unallocated%')
        ORDER BY id LIMIT 1000""",
        (inv, *IMAGE_ARTIFACT_SOURCES),
    ).fetchall()
    hypothesis_timeline = conn.execute(
        "SELECT * FROM timeline_events WHERE investigation_id=? AND event_source IN (?,?) "
        "ORDER BY event_date,event_time LIMIT 5000",
        (inv, *IMAGE_TIMELINE_SOURCES),
    ).fetchall()
    hypotheses = generate_hypotheses(
        [dict(row) for row in hypothesis_artifacts],
        [dict(row) for row in hypothesis_timeline],
    )
    conn.close()
    return render_template("analysis.html", artefacts=artefacts, distribution=distribution,
                           artifact_total=artifact_total, whitelist_total=whitelist_total,
                           file_types=file_types, activity=activity,
                           hypotheses=hypotheses, job=job, tools=tools,
                           filesystem_message=filesystem_analysis.get("message", ""),
                           filesystem_available=filesystem_analysis.get("available"))


@app.route("/artefact/<int:artefact_id>")
def artefact_detail(artefact_id):
    conn = get_db()
    artefact = conn.execute(
        "SELECT * FROM artefacts WHERE id=? AND investigation_id=?",
        (artefact_id, current_investigation_id(conn)),
    ).fetchone()
    conn.close()
    if not artefact:
        return "Artefact introuvable", 404
    return render_template("evidence_details.html", artefact=artefact)


@app.route("/interpretation")
def interpretation():
    conn = get_db()
    inv = current_investigation_id(conn)
    timeline_total = conn.execute(
        """SELECT COUNT(*) FROM timeline_events WHERE investigation_id=?
        AND (event_source IN (?,?) OR event_source LIKE ?)""",
        (inv, *IMAGE_TIMELINE_SOURCES, f"{AUTOPSY_TIMELINE_SOURCE_PREFIX}%"),
    ).fetchone()[0]
    timeline = conn.execute(
        """SELECT * FROM timeline_events WHERE investigation_id=?
        AND (event_source IN (?,?) OR event_source LIKE ?) """
        "ORDER BY event_date,event_time,id LIMIT 5000",
        (inv, *IMAGE_TIMELINE_SOURCES, f"{AUTOPSY_TIMELINE_SOURCE_PREFIX}%"),
    ).fetchall()
    network = conn.execute(
        "SELECT * FROM network_events WHERE investigation_id=? ORDER BY timestamp,id LIMIT 5000", (inv,)
    ).fetchall()
    network_total = conn.execute(
        "SELECT COUNT(*) FROM network_events WHERE investigation_id=?", (inv,)
    ).fetchone()[0]
    image_sources = conn.execute(
        """SELECT original_filename,stored_filename,image_format,file_size
        FROM image_sources WHERE investigation_id=? ORDER BY id""",
        (inv,),
    ).fetchall()
    actual_artifacts = conn.execute(
        """SELECT * FROM artefacts WHERE investigation_id=? AND source IN (?,?) AND
        (category IN ('Browser database (file presence)','Prefetch (file presence)',
        'Registry hive (file presence)','Potential persistence location (file presence)',
        'Recycle Bin (file presence)') OR lower(evidence_status) LIKE '%unallocated%')
        ORDER BY id LIMIT 1000""",
        (inv, *IMAGE_ARTIFACT_SOURCES),
    ).fetchall()
    artifacts_by_category = conn.execute(
        """SELECT category,COUNT(*) AS count FROM artefacts
        WHERE investigation_id=? AND source IN (?,?) GROUP BY category ORDER BY count DESC""",
        (inv, *IMAGE_ARTIFACT_SOURCES),
    ).fetchall()
    documented_hypotheses = conn.execute(
        "SELECT * FROM hypotheses WHERE investigation_id=? ORDER BY id", (inv,)
    ).fetchall()
    conn.close()
    timeline_rows = [dict(row) for row in timeline]
    network_rows = [dict(row) for row in network]
    image_names = {
        Path(row["stored_filename"]).name: row["original_filename"]
        for row in image_sources
    }
    for row in timeline_rows:
        source_page = str(row.get("source_page") or "")
        row["source_label"] = image_names.get(Path(source_page).name, source_page)
    timeline_data = build_timeline_data(timeline_rows, network_rows)
    image_timeline_rows = [
        row for row in timeline_rows if row["event_source"] in IMAGE_TIMELINE_SOURCES
    ]
    hypotheses = generate_hypotheses(
        [dict(row) for row in actual_artifacts], image_timeline_rows
    )
    return render_template(
        "interpretation.html", timeline=timeline, network=network,
        hypotheses=hypotheses, documented_hypotheses=documented_hypotheses,
        artifacts_by_category=artifacts_by_category, timeline_data=timeline_data,
        timeline_total=timeline_total, timeline_preview=timeline_rows[:100],
        network_total=network_total, image_sources=image_sources,
    )


@app.route("/import", methods=["GET", "POST"])
def import_center():
    conn = get_db()
    inv = current_investigation_id(conn)
    if request.method == "POST":
        file = request.files.get("document")
        if not file or not file.filename:
            flash("Sélectionnez un document.", "warning")
        elif Path(file.filename).suffix.lower().lstrip(".") not in {
            "pdf", "csv", "json", "txt", "sha256", "hash", "log"
        }:
            flash("Supports autorisés ici : SHA-256, PDF, CSV, JSON, TXT ou LOG.", "danger")
        else:
            original = secure_filename(file.filename)
            if not original:
                conn.close()
                flash("Nom de fichier invalide.", "danger")
                return redirect(url_for("import_center"))
            filename = f"{inv}_{secrets.token_hex(6)}_{original}"
            destination = Path(config.UPLOAD_FOLDER) / filename
            try:
                file.save(destination)
            except OSError:
                logger.exception("Could not save supporting document for case %s", inv)
                conn.close()
                flash("Échec de l'enregistrement du document complémentaire. Vérifiez l'espace disponible et les autorisations.", "danger")
                return redirect(url_for("import_center"))
            page_count = None
            extraction_status = "Importé"
            notes = ""
            suffix = destination.suffix.lower()
            try:
                extraction_status, parser_notes, page_count = ingest_supporting_file(
                    conn, destination, original, inv
                )
                notes = " ".join(parser_notes)
            except (fitz.FileDataError, OSError, UnicodeError, json.JSONDecodeError, csv.Error) as exc:
                logger.exception("Could not parse supporting document %s for case %s", original, inv)
                extraction_status = "Enregistré; échec de l'analyse automatique"
                notes = str(exc)
            conn.execute(
                "INSERT INTO imported_documents(investigation_id,original_filename,stored_filename,"
                "document_type,page_count,extraction_status,notes,created_at)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (inv, original, filename, suffix.lstrip("."), page_count,
                 extraction_status, notes, utcnow()),
            )
            conn.commit()
            conn.close()
            audit("Import document", original, inv)
            flash(f"Document importé et analysé automatiquement : {extraction_status}", "success")
            if notes:
                flash(notes, "info")
            conn = get_db()
    documents = conn.execute(
        "SELECT * FROM imported_documents WHERE investigation_id=? ORDER BY id DESC", (inv,)
    ).fetchall()
    conn.close()
    return render_template("import.html", documents=documents)


@app.route("/report")
def report():
    conn = get_db()
    inv = current_investigation_id(conn)
    investigation = conn.execute("SELECT * FROM investigations WHERE id=?", (inv,)).fetchone()
    incident = conn.execute("SELECT * FROM incidents WHERE investigation_id=? ORDER BY id DESC LIMIT 1", (inv,)).fetchone()
    system = conn.execute("SELECT * FROM system_information WHERE investigation_id=?", (inv,)).fetchone()
    image = conn.execute(
        "SELECT * FROM image_sources WHERE investigation_id=? ORDER BY id DESC LIMIT 1", (inv,)
    ).fetchone()
    job = conn.execute("SELECT * FROM analysis_jobs WHERE investigation_id=? ORDER BY created_at DESC LIMIT 1", (inv,)).fetchone()
    artefacts = conn.execute(
        "SELECT * FROM artefacts WHERE investigation_id=? AND source IN (?,?) ORDER BY id",
        (inv, *IMAGE_ARTIFACT_SOURCES),
    ).fetchall()
    timeline = conn.execute(
        "SELECT * FROM timeline_events WHERE investigation_id=? ORDER BY event_date,event_time,id",
        (inv,),
    ).fetchall()
    hypotheses = conn.execute("SELECT * FROM hypotheses WHERE investigation_id=?", (inv,)).fetchall()
    custody = conn.execute("SELECT * FROM custody_records WHERE investigation_id=? ORDER BY event_time,id", (inv,)).fetchall()
    reports = conn.execute("SELECT * FROM report_history WHERE investigation_id=? ORDER BY id DESC LIMIT 10", (inv,)).fetchall()
    conn.close()
    return render_template("report.html", investigation=investigation, incident=incident,
                           system=system, image=image, job=job, artefacts=artefacts,
                           timeline=timeline, hypotheses=hypotheses, custody=custody,
                           reports=reports)


@app.route("/report/generate", methods=["POST"])
def generate_forensic_report():
    inv = current_investigation_id()
    conn = get_db()
    investigation = conn.execute("SELECT * FROM investigations WHERE id=?", (inv,)).fetchone()
    image = conn.execute(
        "SELECT * FROM image_sources WHERE investigation_id=? ORDER BY id DESC LIMIT 1", (inv,)
    ).fetchone()
    incident = conn.execute(
        "SELECT * FROM incidents WHERE investigation_id=? ORDER BY id DESC LIMIT 1", (inv,)
    ).fetchone()
    job = conn.execute(
        "SELECT * FROM analysis_jobs WHERE investigation_id=? ORDER BY created_at DESC LIMIT 1", (inv,)
    ).fetchone()
    system = conn.execute(
        "SELECT * FROM system_information WHERE investigation_id=? AND source_page=?",
        (inv, Path(image["stored_filename"]).name if image else ""),
    ).fetchone()
    users = conn.execute(
        "SELECT * FROM user_accounts WHERE investigation_id=? AND source_page=? ORDER BY id",
        (inv, Path(image["stored_filename"]).name if image else ""),
    ).fetchall()
    artefacts = conn.execute(
        "SELECT * FROM artefacts WHERE investigation_id=? AND source IN (?,?) ORDER BY id",
        (inv, *IMAGE_ARTIFACT_SOURCES),
    ).fetchall()
    timeline = conn.execute(
        "SELECT * FROM timeline_events WHERE investigation_id=? ORDER BY event_date,event_time,id",
        (inv,),
    ).fetchall()
    acquisitions = conn.execute(
        "SELECT * FROM acquisitions WHERE investigation_id=? ORDER BY acquisition_date,id",
        (inv,),
    ).fetchall()
    custody = conn.execute(
        "SELECT * FROM custody_records WHERE investigation_id=? ORDER BY event_time,id", (inv,)
    ).fetchall()
    integrity_checks = conn.execute(
        "SELECT * FROM integrity_checks WHERE investigation_id=? ORDER BY verification_date DESC,id DESC",
        (inv,),
    ).fetchall()
    network_events = conn.execute(
        "SELECT * FROM network_events WHERE investigation_id=? ORDER BY timestamp,id", (inv,)
    ).fetchall()
    documented_hypotheses = conn.execute(
        "SELECT * FROM hypotheses WHERE investigation_id=? ORDER BY id", (inv,)
    ).fetchall()
    imported_documents = conn.execute(
        "SELECT * FROM imported_documents WHERE investigation_id=? ORDER BY created_at,id", (inv,)
    ).fetchall()
    whitelist_entries = conn.execute(
        "SELECT * FROM whitelist_entries WHERE investigation_id=? ORDER BY id", (inv,)
    ).fetchall()
    dynamic_hypothesis_artifacts = conn.execute(
        """SELECT * FROM artefacts WHERE investigation_id=? AND source IN (?,?) AND
        (category IN ('Browser database (file presence)','Prefetch (file presence)',
        'Registry hive (file presence)','Potential persistence location (file presence)',
        'Recycle Bin (file presence)') OR lower(evidence_status) LIKE '%unallocated%')
        ORDER BY id LIMIT 1000""",
        (inv, *IMAGE_ARTIFACT_SOURCES),
    ).fetchall()
    conn.close()
    hypotheses = generate_hypotheses(
        [dict(row) for row in dynamic_hypothesis_artifacts],
        [dict(row) for row in timeline[:5000]],
    )
    if not investigation or not image:
        flash("Aucune image d'investigation n'est associée à ce dossier pour générer le rapport.", "warning")
        return redirect(url_for("report"))
    if not job:
        job = {
            "id": "manual",
            "status": investigation["status"],
            "progress": 0,
            "stage": "not available",
            "message": "Aucun traitement automatique n'est associé à ce dossier.",
            "error": None,
            "tools_json": "{}",
            "result_json": "{}",
            "created_at": utcnow(),
            "finished_at": None,
        }
    generated_at = utcnow()
    filename = f"FORENSIX_{inv}_{secrets.token_hex(16)}.pdf"
    destination = Path(config.REPORT_FOLDER) / filename
    try:
        build_report(destination, investigation, image, job, system, users, artefacts, timeline,
                     custody, integrity_checks, network_events, hypotheses,
                     imported_documents, whitelist_entries, documented_hypotheses,
                     incident=incident, acquisitions=acquisitions, generated_at=generated_at)
    except Exception as exc:
        logger.exception("Could not generate forensic report for case %s", inv)
        flash(f"Impossible de générer le rapport : {exc}", "danger")
        return redirect(url_for("report"))
    conn = get_db()
    cursor = conn.execute(
        "INSERT INTO report_history(investigation_id,report_type,filename,generated_by,created_at)"
        " VALUES(?,?,?,?,?)",
        (inv, "PDF", filename, session.get("investigator"), generated_at),
    )
    report_id = cursor.lastrowid
    conn.commit()
    conn.close()
    audit("Generated forensic PDF report", filename, inv)
    return redirect(url_for("report_preview", report_id=report_id))


@app.route("/reports/<int:report_id>")
def report_preview(report_id):
    conn = get_db()
    generated = conn.execute(
        "SELECT * FROM report_history WHERE id=? AND investigation_id=?",
        (report_id, current_investigation_id(conn)),
    ).fetchone()
    conn.close()
    if not generated:
        abort(404)
    return render_template("report_preview.html", generated=generated)


@app.route("/reports/<int:report_id>/file")
def report_file(report_id):
    conn = get_db()
    generated = conn.execute(
        "SELECT * FROM report_history WHERE id=? AND investigation_id=?",
        (report_id, current_investigation_id(conn)),
    ).fetchone()
    conn.close()
    if not generated:
        abort(404)
    path = Path(config.REPORT_FOLDER) / generated["filename"]
    if not path.is_file() or path.parent.resolve() != Path(config.REPORT_FOLDER).resolve():
        abort(404)
    return send_file(path, mimetype="application/pdf", as_attachment=request.args.get("download") == "1",
                     download_name=generated["filename"])


@app.route("/export/<kind>")
def export(kind):
    conn = get_db()
    inv = current_investigation_id(conn)
    if kind == "artefacts":
        rows = conn.execute(
            "SELECT * FROM artefacts WHERE investigation_id=? AND source IN (?,?) ORDER BY id",
            (inv, *IMAGE_ARTIFACT_SOURCES),
        ).fetchall()
        filename = "artefacts.csv"
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(rows[0].keys() if rows else ["aucune donnée"])
        for row in rows:
            writer.writerow([row[k] for k in row.keys()])
        content = output.getvalue()
        mimetype = "text/csv"
    elif kind == "timeline":
        rows = conn.execute(
            """SELECT * FROM timeline_events WHERE investigation_id=?
            AND (event_source IN (?,?) OR event_source LIKE ?) """
            "ORDER BY event_date,event_time,id",
            (inv, *IMAGE_TIMELINE_SOURCES, f"{AUTOPSY_TIMELINE_SOURCE_PREFIX}%"),
        ).fetchall()
        filename = "timeline.csv"
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(rows[0].keys() if rows else ["aucune donnée"])
        for row in rows:
            writer.writerow([row[k] for k in row.keys()])
        content = output.getvalue()
        mimetype = "text/csv"
    elif kind == "json":
        tables = ("investigations", "incidents", "evidence", "custody_records", "acquisitions",
                  "integrity_checks", "system_information", "user_accounts", "artefacts",
                  "timeline_events", "network_events", "hypotheses", "analysis_results",
                  "image_sources", "analysis_jobs")
        data = {}
        for table in tables:
            if table == "system_information":
                rows = conn.execute(f"SELECT * FROM {table} WHERE investigation_id=?", (inv,)).fetchall()
            else:
                rows = conn.execute(f"SELECT * FROM {table} WHERE investigation_id=?", (inv,)).fetchall()
            data[table] = [dict(row) for row in rows]
        filename = "investigation.json"
        content = json.dumps(data, ensure_ascii=False, indent=2)
        mimetype = "application/json"
    elif kind == "sha256":
        rows = conn.execute("SELECT calculated_sha256,original_filename,stored_filename FROM integrity_checks "
                            "WHERE investigation_id=? AND calculated_sha256 IS NOT NULL "
                            "AND stored_filename IS NOT NULL", (inv,)).fetchall()
        filename = "SHA256SUMS.txt"
        content = "".join(f"{row['calculated_sha256']}  uploads/{row['stored_filename']}\n"
                          for row in rows)
        mimetype = "text/plain"
    elif kind == "integrity":
        rows = conn.execute(
            "SELECT evidence_id,original_filename,calculated_sha256,recorded_sha256,reference_sha256,reference_source,"
            "comparison_status,verification_date,investigator_name FROM integrity_checks "
            "WHERE investigation_id=? ORDER BY id DESC", (inv,)
        ).fetchall()
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["ID de preuve", "Nom du fichier", "SHA-256 calculé", "SHA-256 consigné",
                         "SHA-256 de référence", "Statut", "Date", "Enquêteur"])
        for row in rows:
            writer.writerow([row[key] for key in row.keys()])
        filename = "integrity-history.csv"
        content = output.getvalue()
        mimetype = "text/csv"
    else:
        conn.close()
        return "Export inconnu", 404
    conn.close()
    audit("Export", filename, inv)
    return send_file(io.BytesIO(content.encode("utf-8")), mimetype=mimetype,
                     as_attachment=True, download_name=filename)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
