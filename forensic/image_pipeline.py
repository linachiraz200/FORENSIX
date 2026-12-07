import hashlib
import importlib
import json
import logging
import posixpath
import shutil
import struct
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from database.db import get_db, utcnow

CHUNK_SIZE = 4 * 1024 * 1024
MAX_PARTITIONS = 4096
MAX_INDEXED_FILES = 250000
IMAGE_ARTIFACT_SOURCE = "Disk image analysis"
logger = logging.getLogger(__name__)


@lru_cache(maxsize=None)
def load_python_module(module_name):
    try:
        return importlib.import_module(module_name), None
    except (ImportError, OSError) as exc:
        logger.warning("Forensic dependency %s could not be loaded: %s", module_name, exc)
        return None, str(exc)


def update_job(job_id, status=None, progress=None, stage=None, message=None, error=None,
               tools=None, result=None, started=False, finished=False):
    conn = get_db()
    fields = []
    values = []
    updates = {
        "status": status,
        "progress": progress,
        "stage": stage,
        "message": message,
        "error": error,
        "tools_json": json.dumps(tools, ensure_ascii=False) if tools is not None else None,
        "result_json": json.dumps(result, ensure_ascii=False) if result is not None else None,
        "started_at": utcnow() if started else None,
        "finished_at": utcnow() if finished else None,
    }
    for column, value in updates.items():
        if value is not None:
            fields.append(f"{column}=?")
            values.append(value)
    if fields:
        values.append(job_id)
        conn.execute(f"UPDATE analysis_jobs SET {', '.join(fields)} WHERE id=?", values)
        conn.commit()
    conn.close()


def hash_file(path, job_id=None, progress_start=5, progress_end=45):
    size = path.stat().st_size
    digest = hashlib.sha256()
    read = 0
    last_progress = 0
    with path.open("rb") as source:
        while True:
            chunk = source.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            read += len(chunk)
            if job_id and size and (read - last_progress >= 128 * 1024 * 1024 or read == size):
                progress = progress_start + int((progress_end - progress_start) * read / size)
                update_job(job_id, status="running", progress=min(progress, progress_end),
                           stage="integrity", message=f"Calcul SHA-256 : {read:,} / {size:,} octets")
                last_progress = read
    return digest.hexdigest().upper()


def detect_tools():
    pytsk3, _ = load_python_module("pytsk3")
    pyewf, _ = load_python_module("pyewf")
    registry, _ = load_python_module("Registry")
    tools = {
        "Bibliothèque Python — pytsk3": pytsk3 is not None,
        "Bibliothèque Python — pyewf": pyewf is not None,
        "Bibliothèque Python — python-registry": registry is not None,
    }
    for name in ("mmls", "fls", "istat", "fsstat"):
        tools[f"Exécutable Sleuth Kit — {name}"] = shutil.which(name) is not None
    for name in ("ewfinfo", "ewfmount", "autopsy"):
        tools[f"Outil externe facultatif — {name}"] = shutil.which(name) is not None
    return tools


def expand_ewf_to_raw(source_path, destination_path, job_id=None):
    pyewf, load_error = load_python_module("pyewf")
    if pyewf is None:
        raise RuntimeError(
            "La bibliothèque Python pyewf est nécessaire pour lire cette image E01. "
            f"Erreur de chargement : {load_error or 'module indisponible'}"
        )

    segments = pyewf.glob(str(source_path))
    if not segments:
        raise ValueError("Aucun segment EWF n'a été trouvé pour cette image E01.")

    handle = pyewf.handle()
    try:
        handle.open(segments)
        media_size = handle.get_media_size()
        available_space = shutil.disk_usage(destination_path.parent).free
        safety_margin = 64 * 1024 * 1024
        if available_space < media_size + safety_margin:
            raise OSError(
                f"Espace temporaire insuffisant : {available_space:,} octets libres "
                f"pour {media_size:,} octets requis, hors marge de sécurité."
            )

        offset = 0
        next_progress = 128 * 1024 * 1024
        with destination_path.open("wb") as destination:
            while offset < media_size:
                chunk_size = min(CHUNK_SIZE, media_size - offset)
                chunk = handle.read_buffer_at_offset(chunk_size, offset)
                if len(chunk) != chunk_size:
                    raise OSError(
                        f"Lecture EWF incomplète à l'offset {offset:,} : "
                        f"{len(chunk):,}/{chunk_size:,} octets reçus."
                    )
                destination.write(chunk)
                offset += len(chunk)
                if job_id and (offset >= next_progress or offset == media_size):
                    progress = 45 + int(5 * offset / media_size) if media_size else 50
                    update_job(
                        job_id,
                        status="running",
                        progress=min(progress, 50),
                        stage="prepare_ewf",
                        message=f"Lecture E01 via pyewf : {offset:,} / {media_size:,} octets",
                    )
                    next_progress = offset + 128 * 1024 * 1024
        return media_size
    finally:
        handle.close()


def detect_image_format(path):
    suffix = path.suffix.lower()
    with path.open("rb") as source:
        header = source.read(16)
    if header.startswith(b"EVF\x09\r\n\xff\x00"):
        return "E01"
    if suffix in {".raw", ".dd", ".img"}:
        return "RAW"
    if suffix == ".e01":
        return "E01 (signature non reconnue)"
    return "UNKNOWN"


def scan_raw_partitions(path, image_format, job_id=None):
    if image_format != "RAW":
        return [], ["Le flux E01 doit être décompressé par pyewf avant l'analyse des partitions."]
    partitions = []
    notes = []
    with path.open("rb") as image:
        image.seek(0)
        sector0 = image.read(512)
        if len(sector0) < 512:
            return [], ["Image trop petite pour contenir un secteur de démarrage complet."]
        sector_size = 512
        signature = sector0[510:512] == b"\x55\xaa"
        gpt_lba = 1 if signature and sector0[450] == 0xEE else 1
        image.seek(gpt_lba * sector_size)
        gpt_header = image.read(512)
        if gpt_header[:8] == b"EFI PART":
            entry_lba = struct.unpack_from("<Q", gpt_header, 72)[0]
            entry_count = min(struct.unpack_from("<I", gpt_header, 80)[0], MAX_PARTITIONS)
            entry_size = struct.unpack_from("<I", gpt_header, 84)[0]
            if entry_size < 128 or entry_size > 4096:
                notes.append("Table GPT détectée, mais la taille des entrées est invalide.")
            else:
                image.seek(entry_lba * sector_size)
                for index in range(entry_count):
                    raw = image.read(entry_size)
                    if len(raw) != entry_size:
                        break
                    type_guid = raw[:16]
                    if type_guid == b"\x00" * 16:
                        continue
                    start_lba, end_lba = struct.unpack_from("<QQ", raw, 32)
                    name = raw[56:min(entry_size, 128)].decode("utf-16le", errors="ignore").rstrip("\x00")
                    partitions.append({
                        "index": index + 1,
                        "table": "GPT",
                        "name": name or f"GPT partition {index + 1}",
                        "type_guid": str(uuid.UUID(bytes_le=type_guid)),
                        "start_offset": start_lba * sector_size,
                        "size_bytes": (end_lba - start_lba + 1) * sector_size,
                        "sector_size": sector_size,
                    })
        elif signature:
            for index in range(4):
                offset = 446 + index * 16
                entry = sector0[offset:offset + 16]
                partition_type = entry[4]
                start_lba, sectors = struct.unpack_from("<II", entry, 8)
                if partition_type and sectors:
                    partitions.append({
                        "index": index + 1,
                        "table": "MBR",
                        "name": f"MBR partition {index + 1}",
                        "type_code": f"0x{partition_type:02X}",
                        "start_offset": start_lba * sector_size,
                        "size_bytes": sectors * sector_size,
                        "sector_size": sector_size,
                    })
        else:
            notes.append("Aucune signature MBR/GPT reconnue au début de l'image.")

        for index, partition in enumerate(partitions):
            image.seek(partition["start_offset"])
            boot = image.read(512)
            fs_type, fs_details = detect_filesystem(boot)
            partition["filesystem"] = fs_type
            partition["filesystem_details"] = fs_details
            if job_id and partitions:
                progress = 52 + int((index + 1) * 20 / len(partitions))
                update_job(job_id, status="running", progress=progress, stage="partitions",
                           message=f"Analyse des partitions : {index + 1} / {len(partitions)}")
    if not partitions:
        notes.append("Aucune partition n'a pu être identifiée automatiquement.")
    return partitions, notes


def detect_filesystem(boot_sector):
    if len(boot_sector) < 512:
        return "UNKNOWN", {}
    if boot_sector[3:11] == b"NTFS    ":
        bytes_per_sector = struct.unpack_from("<H", boot_sector, 11)[0]
        sectors_per_cluster = boot_sector[13]
        total_sectors = struct.unpack_from("<Q", boot_sector, 40)[0]
        mft_cluster = struct.unpack_from("<q", boot_sector, 48)[0]
        serial = boot_sector[72:80].hex().upper()
        return "NTFS", {
            "bytes_per_sector": bytes_per_sector,
            "sectors_per_cluster": sectors_per_cluster,
            "total_sectors": total_sectors,
            "mft_cluster": mft_cluster,
            "volume_serial": serial,
        }
    if boot_sector[3:11] == b"EXFAT   ":
        return "exFAT", {}
    if boot_sector[82:90] == b"FAT32   ":
        return "FAT32", {}
    if boot_sector[54:62] in {b"FAT12   ", b"FAT16   "}:
        return boot_sector[54:62].decode("ascii", errors="replace").strip(), {}
    return "UNKNOWN", {}


def extract_with_tsk(path, image_format, investigation_id, job_id, partitions, source_name=None):
    pytsk3, load_error = load_python_module("pytsk3")
    if pytsk3 is None:
        return extract_with_fls(
            path, image_format, investigation_id, job_id, partitions,
            pytsk_error=load_error or "module indisponible",
        )

    image_type = getattr(pytsk3, "TSK_IMG_TYPE_EWF_EWF", None) if image_format == "E01" else \
        getattr(pytsk3, "TSK_IMG_TYPE_RAW", None)
    if image_type is None:
        return extract_with_fls(
            path, image_format, investigation_id, job_id, partitions,
            pytsk_error=f"Le format {image_format} n'est pas pris en charge par pytsk3.",
        )
    image = pytsk3.Img_Info(url=str(path), type=image_type)
    fs_count = 0
    indexed = 0
    artifact_count = 0
    read_errors = {"count": 0, "examples": []}
    seen_paths = set()
    profile_paths = set()
    observations = {
        "windows_registry_hives": [],
        "browser_databases": [],
        "prefetch_files": [],
        "startup_or_scheduled_task_files": [],
    }
    conn = get_db()
    try:
        offsets = [(0, None)]
        if image_format == "RAW" and partitions:
            recognized_partitions = [
                item for item in partitions if item.get("filesystem") != "UNKNOWN"
            ]
            partitions_to_open = recognized_partitions or partitions
            offsets = [
                (item["start_offset"], item.get("index")) for item in partitions_to_open
            ]
        seen_offsets = set()
        for offset, partition_index in offsets:
            if offset in seen_offsets:
                continue
            seen_offsets.add(offset)
            try:
                fs = pytsk3.FS_Info(image, offset=offset)
            except Exception as exc:
                note_read_error(read_errors, f"filesystem at offset {offset}", exc)
                continue
            fs_count += 1
            partition_prefix = f"/[partition-{partition_index}]" if partition_index else ""
            stack = [("/", fs.open_dir(path="/"))]
            while stack and indexed < MAX_INDEXED_FILES:
                parent_path, directory = stack.pop()
                for entry in iter_directory_entries(directory, parent_path, read_errors):
                    if indexed >= MAX_INDEXED_FILES:
                        break
                    name_info = getattr(entry, "info", None)
                    meta = getattr(name_info, "meta", None)
                    name_record = getattr(name_info, "name", None)
                    raw_name = getattr(name_record, "name", b"")
                    if isinstance(raw_name, bytes):
                        name = raw_name.decode("utf-8", errors="replace").rstrip("\x00")
                    else:
                        name = str(raw_name)
                    if name in {"", ".", ".."} or meta is None:
                        continue
                    full_path = (parent_path.rstrip("/") + "/" + name).replace("//", "/")
                    artifact_path = f"{partition_prefix}{full_path}"
                    if (offset, full_path) in seen_paths:
                        continue
                    seen_paths.add((offset, full_path))
                    indexed += 1
                    meta_type = getattr(meta, "type", None)
                    is_directory = meta_type == getattr(pytsk3, "TSK_FS_META_TYPE_DIR", -1)
                    if is_directory:
                        normalized_path = full_path.replace("\\", "/").lower()
                        for profile_root in ("/users/", "/documents and settings/"):
                            if normalized_path.startswith(profile_root):
                                profile_name = full_path.split("/")[2]
                                if profile_name.lower() not in {
                                    "all users", "default", "default user", "public"
                                }:
                                    profile_paths.add(
                                        f"{partition_prefix}/{full_path.split('/')[1]}/{profile_name}"
                                        if partition_prefix else
                                        f"{full_path.split('/')[1]}/{profile_name}"
                                    )
                        try:
                            stack.append((full_path, fs.open_dir(path=full_path)))
                        except Exception as exc:
                            note_read_error(read_errors, full_path, exc)
                        continue
                    category = classify_path(full_path)
                    if category == "Registry hive (file presence)":
                        observations["windows_registry_hives"].append(artifact_path)
                    elif category == "Prefetch (file presence)":
                        observations["prefetch_files"].append(artifact_path)
                    elif category == "Browser database (file presence)":
                        observations["browser_databases"].append(artifact_path)
                    elif category == "Potential persistence location (file presence)":
                        observations["startup_or_scheduled_task_files"].append(artifact_path)

                    artifact_count += 1
                    created = getattr(meta, "crtime", 0) or 0
                    modified = getattr(meta, "mtime", 0) or 0
                    accessed = getattr(meta, "atime", 0) or 0
                    allocated = True
                    unallocated_flag = getattr(pytsk3, "TSK_FS_META_FLAG_UNALLOC", 0)
                    if unallocated_flag:
                        allocated = not bool(getattr(meta, "flags", 0) & unallocated_flag)
                    conn.execute(
                        """INSERT INTO artefacts(investigation_id,artefact_id,name,original_path,category,
                        file_type,timestamp,source,analysis_tool,description,interpretation,limitations,
                        evidence_status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (investigation_id, f"AUTO-{artifact_count:06d}", name, artifact_path,
                         category, "File", str(modified or ""),
                         IMAGE_ARTIFACT_SOURCE, "pytsk3",
                         "Métadonnées du système de fichiers indexées; le contenu n'est pas interprété lors de cette étape.",
                         "Présence du fichier ou métadonnées non allouées uniquement; cela ne prouve ni accès, ni exécution, ni intention.",
                         "Les horodatages proviennent des métadonnées du système de fichiers; leur fuseau et leur signification nécessitent un contexte.",
                         "Allocated" if allocated else "Unallocated metadata", utcnow()),
                    )
                    for timestamp_value, timestamp_label in (
                        (created, "Création — métadonnées du système de fichiers"),
                        (modified, "Modification — métadonnées du système de fichiers"),
                        (accessed, "Accès — métadonnées du système de fichiers"),
                    ):
                        if timestamp_value <= 0:
                            continue
                        try:
                            timestamp = datetime.fromtimestamp(timestamp_value, timezone.utc)
                        except (OSError, OverflowError, ValueError):
                            continue
                        conn.execute(
                            """INSERT INTO timeline_events(investigation_id,event_date,event_time,artefact,
                            event_type,event_source,interpretation,timestamp_category,source_page)
                            VALUES(?,?,?,?,?,?,?,?,?)""",
                            (investigation_id, timestamp.strftime("%Y-%m-%d"),
                             timestamp.strftime("%H:%M:%S UTC"), artifact_path,
                             category, "Métadonnées du système de fichiers (pytsk3)",
                             "Horodatage de métadonnée uniquement; ne prouve ni action d'un utilisateur ni causalité.",
                             timestamp_label, source_name or path.name),
                        )
                if indexed % 5000 == 0:
                    conn.commit()
                    update_job(job_id, status="running",
                               progress=min(93, 73 + indexed // 12500),
                               stage="filesystem",
                               message=f"Indexation en lecture seule : {indexed:,} entrées")
        conn.commit()
    finally:
        conn.close()
    return {
        "available": True,
        "filesystems_opened": fs_count,
        "files_indexed": indexed,
        "artifacts": artifact_count,
        "truncated": indexed >= MAX_INDEXED_FILES,
        "read_errors": read_errors,
        "profile_directories_observed": sorted(profile_paths),
        "observations": observations,
        "message": "Indexation de métadonnées via pytsk3 uniquement; aucun fichier n'a été exécuté.",
    }


def note_read_error(read_errors, location, error):
    read_errors["count"] += 1
    if len(read_errors["examples"]) < 10:
        read_errors["examples"].append(f"{location}: {error}")


def iter_directory_entries(directory, directory_path, read_errors):
    try:
        entries = iter(directory)
    except Exception as exc:
        note_read_error(read_errors, directory_path, exc)
        return
    while True:
        try:
            yield next(entries)
        except StopIteration:
            return
        except Exception as exc:
            note_read_error(read_errors, directory_path, exc)
            return


def classify_path(path):
    normalized = path.lower()
    if "$recycle.bin" in normalized or "/recycler/" in normalized:
        return "Recycle Bin (file presence)"
    if Path(normalized).name in {"sam", "system", "software", "ntuser.dat"}:
        return "Registry hive (file presence)"
    if "/prefetch/" in normalized and normalized.endswith(".pf"):
        return "Prefetch (file presence)"
    if any(item in normalized for item in (
        "history", "places.sqlite", "webcache", "cookies.sqlite", "downloads"
    )) and normalized.endswith((".sqlite", ".sqlite3", ".db", "history")):
        return "Browser database (file presence)"
    if "startup" in normalized or "scheduledtasks" in normalized or "/tasks/" in normalized:
        return "Potential persistence location (file presence)"
    return "File system"


def extract_with_fls(path, image_format, investigation_id, job_id, partitions, pytsk_error):
    pytsk_detail = (pytsk_error or "module indisponible").rstrip(" .")
    executable = shutil.which("fls")
    if not executable:
        return {
            "available": False,
            "files_indexed": 0,
            "artifacts": 0,
            "message": (
                f"pytsk3 n'a pas pu être chargé : {pytsk_detail}. "
                "Repli Sleuth Kit indisponible : fls n'est pas installé ou autorisé."
            ),
        }

    offsets = [(0, None, 512)]
    if image_format == "RAW" and partitions:
        recognized = [item for item in partitions if item.get("filesystem") != "UNKNOWN"]
        selected = recognized or partitions
        offsets = [
            (item["start_offset"], item.get("index"), item.get("sector_size") or 512)
            for item in selected
        ]

    conn = get_db()
    filesystems_opened = 0
    indexed = 0
    artifact_count = 0
    truncated = False
    read_errors = {"count": 0, "examples": []}
    profile_paths = set()
    observations = {
        "windows_registry_hives": [],
        "browser_databases": [],
        "prefetch_files": [],
        "startup_or_scheduled_task_files": [],
    }
    try:
        for offset, partition_index, sector_size in offsets:
            if indexed >= MAX_INDEXED_FILES:
                truncated = True
                break
            if offset % sector_size:
                note_read_error(
                    read_errors, f"partition offset {offset}",
                    ValueError(f"offset not aligned to {sector_size}-byte sectors"),
                )
                continue
            command = [executable, "-r", "-m", "/", "-b", str(sector_size)]
            if offset:
                command.extend(["-o", str(offset // sector_size)])
            command.append(str(path))

            with tempfile.TemporaryFile(
                mode="w+t", encoding="utf-8", errors="replace"
            ) as stderr_output:
                try:
                    process = subprocess.Popen(
                        command,
                        stdout=subprocess.PIPE,
                        stderr=stderr_output,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                    )
                except OSError as exc:
                    note_read_error(read_errors, f"fls at offset {offset}", exc)
                    continue

                if process.stdout is None:
                    process.terminate()
                    process.wait()
                    note_read_error(
                        read_errors, f"fls at offset {offset}",
                        RuntimeError("fls standard output was not available"),
                    )
                    continue

                try:
                    for line in process.stdout:
                        fields = line.rstrip("\r\n").split("|")
                        if len(fields) != 11:
                            note_read_error(
                                read_errors, f"fls at offset {offset}",
                                ValueError("invalid Sleuth Kit body-file record"),
                            )
                            continue

                        raw_path = fields[1].replace("\\", "/")
                        path_parts = [
                            part for part in raw_path.split("/")
                            if part and part not in {".", ".."}
                        ]
                        if not path_parts:
                            continue
                        indexed += 1
                        file_name = path_parts[-1]
                        full_path = "/" + posixpath.join(*path_parts)
                        artifact_path = (
                            f"/[partition-{partition_index}]{full_path}"
                            if partition_index else full_path
                        )
                        is_directory = fields[3].lower().startswith("d/")
                        if is_directory:
                            normalized_path = full_path.lower()
                            for profile_root in ("/users/", "/documents and settings/"):
                                if normalized_path.startswith(profile_root):
                                    profile_name = path_parts[1]
                                    if profile_name.lower() not in {
                                        "all users", "default", "default user", "public"
                                    }:
                                        profile_paths.add(
                                            f"/{path_parts[0]}/{profile_name}"
                                        )
                            continue

                        category = classify_path(artifact_path)
                        if category == "Registry hive (file presence)":
                            observations["windows_registry_hives"].append(artifact_path)
                        elif category == "Prefetch (file presence)":
                            observations["prefetch_files"].append(artifact_path)
                        elif category == "Browser database (file presence)":
                            observations["browser_databases"].append(artifact_path)
                        elif category == "Potential persistence location (file presence)":
                            observations["startup_or_scheduled_task_files"].append(artifact_path)

                        artifact_count += 1
                        modified = fields[8] if fields[8] != "0" else ""
                        file_type = Path(file_name).suffix.upper().lstrip(".") or "File"
                        conn.execute(
                            """INSERT INTO artefacts(investigation_id,artefact_id,name,original_path,
                            category,file_type,timestamp,source,analysis_tool,description,interpretation,
                            limitations,evidence_status,created_at)
                            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                            (investigation_id, f"AUTO-FLS-{artifact_count:06d}", file_name,
                             artifact_path, category, file_type, modified, IMAGE_ARTIFACT_SOURCE,
                             "Sleuth Kit fls",
                             "Nom et métadonnées retournés par fls; le contenu du fichier n'a pas été analysé.",
                             "Présence d'une entrée de système de fichiers uniquement; aucune action utilisateur n'est déduite.",
                             "Le repli fls ne décode pas le contenu, l'allocation ou le fuseau des timestamps.",
                             "Filesystem metadata only", utcnow()),
                        )
                        if indexed % 5000 == 0:
                            conn.commit()
                            if job_id:
                                update_job(
                                    job_id,
                                    status="running",
                                    progress=min(93, 73 + indexed // 12500),
                                    stage="filesystem",
                                    message=f"Indexation via Sleuth Kit fls : {indexed:,} entrées",
                                )
                        if indexed >= MAX_INDEXED_FILES:
                            truncated = True
                            try:
                                process.terminate()
                            except ProcessLookupError:
                                pass
                            break
                finally:
                    process.stdout.close()
                    return_code = process.wait()

                if return_code == 0 or truncated:
                    filesystems_opened += 1
                elif stderr_output.tell():
                    stderr_output.seek(0)
                    note_read_error(
                        read_errors, f"fls at offset {offset}",
                        RuntimeError(stderr_output.read(500)),
                    )
                elif return_code:
                    note_read_error(
                        read_errors, f"fls at offset {offset}",
                        RuntimeError(f"fls exited with status {return_code}"),
                    )
            conn.commit()
    finally:
        conn.close()

    available = filesystems_opened > 0
    message = (
        "Indexation de métadonnées via Sleuth Kit fls; le contenu des fichiers n'a pas été analysé."
        if available else
        f"pytsk3 n'a pas pu être chargé : {pytsk_detail}. "
        "Le repli fls n'a pas pu lire de système de fichiers."
    )
    return {
        "available": available,
        "backend": "Sleuth Kit fls",
        "filesystems_opened": filesystems_opened,
        "files_indexed": indexed,
        "artifacts": artifact_count,
        "truncated": truncated,
        "read_errors": read_errors,
        "profile_directories_observed": sorted(profile_paths),
        "observations": observations,
        "message": message,
    }


def run_analysis(job_id, investigation_id, path):
    scratch_directory = None
    try:
        update_job(job_id, status="running", progress=1, stage="identify",
                   message="Vérification du fichier image", started=True)
        image_format = detect_image_format(path)
        if image_format.startswith("E01") and image_format != "E01":
            raise ValueError("L'extension E01 ne correspond pas à la signature EWF attendue.")
        if image_format == "UNKNOWN":
            raise ValueError("Format non reconnu. Utilisez une image RAW ou E01 authentique.")

        file_size = path.stat().st_size
        tools = detect_tools()
        digest = hash_file(path, job_id)
        conn = get_db()
        conn.execute(
            """UPDATE image_sources SET image_format=?,file_size=?,sha256=?
               WHERE investigation_id=?""",
            (image_format, file_size, digest, investigation_id),
        )
        conn.execute(
            """UPDATE evidence SET file_format=?,file_size=?,sha256=?,acquisition_status=?
               WHERE investigation_id=? AND evidence_id='EV-001'""",
            (image_format, file_size, digest, "Image existante importée; aucune acquisition physique effectuée",
             investigation_id),
        )
        conn.execute(
            """INSERT INTO integrity_checks(investigation_id,evidence_id,original_filename,stored_filename,
            file_size,calculated_sha256,reference_sha256,comparison_status,verification_date,investigator_name)
            SELECT ?, 'EV-001', original_filename, stored_filename, ?, ?, NULL,
            'REFERENCE NOT AVAILABLE', ?, 'FORENSIX automated pipeline'
            FROM image_sources WHERE investigation_id=?""",
            (investigation_id, file_size, digest, utcnow(), investigation_id),
        )
        conn.commit()
        conn.close()

        analysis_path = path
        analysis_format = image_format
        if image_format == "E01":
            scratch_directory = tempfile.TemporaryDirectory(prefix="forensix-ewf-")
            analysis_path = Path(scratch_directory.name) / "image-decompressee.raw"
            media_size = expand_ewf_to_raw(path, analysis_path, job_id)
            analysis_format = "RAW"
            logger.info(
                "Prepared temporary EWF analysis stream for case %s (%s bytes)",
                investigation_id,
                media_size,
            )

        update_job(
            job_id,
            progress=50,
            stage="partitions",
            message="Lecture des métadonnées et partitions",
            tools=tools,
        )
        partitions, notes = scan_raw_partitions(analysis_path, analysis_format, job_id)
        result = {
            "image_format": image_format,
            "processing_backend": (
                "pyewf → fichier RAW temporaire → pytsk3"
                if image_format == "E01" else "pytsk3 sur image RAW en lecture seule"
            ),
            "file_size": file_size,
            "sha256": digest,
            "partitions": partitions,
            "notes": notes,
            "tools": tools,
        }
        conn = get_db()
        conn.execute(
            """INSERT INTO analysis_results(investigation_id,section,title,result,source_reference,
            limitations,created_at) VALUES(?,?,?,?,?,?,?)""",
            (investigation_id, "Identification", "Disk image metadata",
             json.dumps(result, ensure_ascii=False), path.name,
             "Les métadonnées de partition sont lues sans montage; l'indexation des systèmes de fichiers utilise pytsk3.",
             utcnow()),
        )
        conn.commit()
        conn.close()

        update_job(job_id, progress=72, stage="filesystem", message="Recherche d'artefacts via pytsk3")
        tsk_result = extract_with_tsk(
            analysis_path,
            analysis_format,
            investigation_id,
            job_id,
            partitions,
            source_name=path.name,
        )
        result["filesystem_analysis"] = tsk_result
        warnings = list(notes)
        if not tsk_result["available"]:
            warnings.append(tsk_result["message"])
        elif tsk_result.get("truncated"):
            warnings.append(
                f"L'indexation des fichiers s'est arrêtée à {MAX_INDEXED_FILES:,} entrées."
            )
        if tsk_result.get("read_errors", {}).get("count"):
            errors = tsk_result["read_errors"]
            warnings.append(
                f"Erreurs de lecture du système de fichiers : {errors['count']}. "
                f"Exemples : {'; '.join(errors['examples'])}"
            )
        if not tools["Bibliothèque Python — python-registry"]:
            warnings.append(
                "La bibliothèque python-registry est absente; les valeurs des ruches Windows ne sont pas décodées."
            )
        else:
            warnings.append(
                "La bibliothèque python-registry est disponible, mais le décodage des ruches Windows "
                "n'est pas encore implémenté dans ce pipeline."
            )
        if tsk_result.get("available"):
            conn = get_db()
            observations = tsk_result.get("observations", {})
            has_hives = bool(observations.get("windows_registry_hives"))
            windows_indicated = has_hives or bool(tsk_result.get("profile_directories_observed"))
            conn.execute(
                """INSERT OR REPLACE INTO system_information(investigation_id,operating_system,
                computer_name,timezone,disk_partitions,volumes,total_image_size,source_page)
                VALUES(?,?,?,?,?,?,?,?)""",
                (investigation_id,
                 "Indicateurs d'une installation Windows observés; version exacte non décodée"
                 if windows_indicated else "Aucun indicateur de système décodé",
                 "Non extrait — parser de registre non exécuté",
                 "Non extrait — parser de registre non exécuté",
                 json.dumps(partitions, ensure_ascii=False),
                 ", ".join(item["filesystem"] for item in partitions) or "Aucun volume décodé",
                 file_size, path.name),
            )
            for profile in tsk_result.get("profile_directories_observed", []):
                username = profile.split("/", 1)[-1]
                conn.execute(
                    """INSERT INTO user_accounts(investigation_id,username,profile_path,account_type,source_page)
                    VALUES(?,?,?,?,?)""",
                    (investigation_id, username, profile,
                     "Répertoire de profil observé; compte non confirmé", path.name),
                )
            conn.execute(
                """INSERT INTO acquisitions(investigation_id,filename,file_format,file_size,sha256,
                operator_name,acquisition_date,tool,method,status,metadata,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                (investigation_id, path.name, image_format, file_size, digest,
                 "Importation automatique FORENSIX", utcnow(), "FORENSIX / analyseur disponible",
                 "Importation d'une image existante en lecture seule; aucune acquisition physique effectuée",
                 "Intégrité de l'image calculée; métadonnées uniquement",
                 json.dumps({"partitions": partitions, "tools": tools}, ensure_ascii=False),
                 utcnow()),
            )
            conn.commit()
            conn.close()
            if not has_hives:
                warnings.append("Aucune ruche de registre Windows identifiable par le chemin indexé.")

        conn = get_db()
        conn.execute(
            """UPDATE investigations SET description=?,status='processed',updated_at=? WHERE id=?""",
            (f"Analyse automatique terminée avec {len(warnings)} limitation(s) technique(s).",
             utcnow(), investigation_id),
        )
        conn.execute(
            """INSERT INTO analysis_results(investigation_id,section,title,result,source_reference,
            limitations,created_at) VALUES(?,?,?,?,?,?,?)""",
            (investigation_id, "Pipeline", "Analysis run",
             json.dumps({"result": result, "warnings": warnings}, ensure_ascii=False),
             path.name, "; ".join(warnings) or "Aucune limitation supplémentaire signalée.", utcnow()),
        )
        conn.commit()
        conn.close()
        status = "completed_with_warnings" if warnings else "completed"
        result["warnings"] = warnings
        update_job(job_id, status=status, progress=100, stage="complete",
                   message="Analyse terminée" if not warnings else
                   f"Analyse terminée avec {len(warnings)} limitation(s).",
                   tools=tools, result=result, finished=True)
    except Exception as exc:
        logger.exception("Forensic processing failed for job %s", job_id)
        conn = get_db()
        conn.execute(
            "UPDATE investigations SET status='failed',description=?,updated_at=? WHERE id=?",
            (f"Échec de l'analyse automatique : {exc}", utcnow(), investigation_id),
        )
        conn.commit()
        conn.close()
        update_job(job_id, status="failed", stage="error", error=str(exc),
                   message="Échec du traitement", finished=True)
    finally:
        if scratch_directory is not None:
            scratch_directory.cleanup()
