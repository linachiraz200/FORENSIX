import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from werkzeug.security import generate_password_hash
import config


def get_db():
    conn = sqlite3.connect(config.DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def init_db():
    Path(config.DATABASE).parent.mkdir(parents=True, exist_ok=True)
    conn = get_db()
    schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
    conn.executescript(schema)
    ensure_column(conn, "custody_records", "event_type", "TEXT")
    ensure_column(conn, "custody_records", "investigator_name", "TEXT")
    ensure_column(conn, "custody_records", "amends_record_id", "INTEGER")
    ensure_column(conn, "custody_records", "amendment_reason", "TEXT")
    ensure_column(conn, "integrity_checks", "recorded_sha256", "TEXT")
    ensure_column(conn, "integrity_checks", "reference_source", "TEXT")
    ensure_column(conn, "integrity_checks", "investigator_name", "TEXT")
    ensure_column(conn, "integrity_checks", "stored_filename", "TEXT")
    seed_database(conn)
    conn.execute(
        """UPDATE integrity_checks
           SET recorded_sha256=calculated_sha256,
               calculated_sha256=NULL,
               investigator_name='Rapport de référence'
           WHERE evidence_id='EV-001'
             AND original_filename='2020JimmyWilson.E01'
             AND verification_date='13/11/2026'
             AND comparison_status='REFERENCE NOT AVAILABLE'
             AND reference_sha256 IS NULL
             AND calculated_sha256='6C18F662744D55E2769D9510F6173F04DAB668C42B67EF27B675D22E628B4ED5'
             AND recorded_sha256 IS NULL"""
    )
    conn.commit()
    conn.close()


def ensure_column(conn, table, column, column_type):
    columns = {
        row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
    }
    if column not in columns:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {column_type}")


def seed_database(conn):
    if conn.execute("SELECT COUNT(*) FROM investigators").fetchone()[0] == 0:
        conn.execute(
            "INSERT INTO investigators(name,username,password_hash,role,created_at) VALUES(?,?,?,?,?)",
            ("Administrateur FORENSIX", "admin",
             generate_password_hash("admin123"), "administrator", utcnow()),
        )

    if conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0] == 0:
        conn.execute(
            "INSERT INTO investigations(id,title,description,status,incident_date,investigator_name,created_at,updated_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("DF-2026-001", "Enquête DF-2026-001",
             "Information non disponible dans le document fourni.", "active",
             "2026-11-13", "Information non disponible dans le document fourni.",
             utcnow(), utcnow()),
        )
        inv = "DF-2026-001"
        conn.execute(
            "INSERT INTO incidents(investigation_id,incident_id,title,category,description,affected_computer,"
            "priority,status,investigator_name,notes,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (inv, "DF-2026-001", "Incident DF-2026-001",
             "Unusual system activity",
             "Description détaillée non disponible dans le document fourni.",
             "IACIS-HDD-2014", "À confirmer", "À vérifier",
             "Information non disponible dans le document fourni.",
             "Les informations ont été limitées aux données du rapport de référence.", utcnow()),
        )
        conn.execute(
            "INSERT INTO system_information(investigation_id,operating_system,computer_name,computer_identifier,"
            "windows_version,file_system,timezone,disk_partitions,volumes,total_image_size,source_page)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (inv, "À vérifier — information non confirmée", "IACIS-HDD-2014",
             "IACIS-HDD-2014", "À vérifier — information non confirmée",
             "À vérifier — information non confirmée",
             "Eastern Standard Time (UTC-05:00)",
             "À vérifier — information non confirmée",
             "À vérifier — information non confirmée", 309818835, "Rapport de référence"),
        )
        for username, rid, account_type in [
            ("BillyBob", "1000", "À vérifier — information non confirmée"),
            ("VSgt. Joe T. Nameless", "1003", "À vérifier — information non confirmée"),
            ("Jimmy Wilson", "1004", "À vérifier — information non confirmée"),
            ("Administrator", "500", "À vérifier — information non confirmée"),
            ("Guest", "501", "À vérifier — information non confirmée"),
        ]:
            conn.execute(
                "INSERT INTO user_accounts(investigation_id,username,rid,account_type,source_page)"
                " VALUES(?,?,?,?,?)",
                (inv, username, rid, account_type, "Rapport de référence"),
            )
        conn.execute(
            "INSERT INTO evidence(investigation_id,evidence_id,evidence_name,evidence_type,source,file_format,"
            "acquisition_status,description,original_filename,file_size,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (inv, "EV-001", "2020JimmyWilson.E01", "Forensic disk image",
             "Rapport de référence", "E01", "À vérifier — acquisition non exécutée",
             "Image disque fournie dans le contexte du rapport.", "2020JimmyWilson.E01",
             309818835, utcnow()),
        )
        conn.execute(
            "INSERT INTO integrity_checks(investigation_id,evidence_id,original_filename,file_size,"
            "calculated_sha256,reference_sha256,comparison_status,verification_date)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (inv, "EV-001", "2020JimmyWilson.E01", 309818835,
             "6C18F662744D55E2769D9510F6173F04DAB668C42B67EF27B675D22E628B4ED5",
             None, "REFERENCE NOT AVAILABLE",
             "13/11/2026"),
        )
        artefacts = [
            ("ART-001", "New Price List.txt", "New Prices folder", "File", "À vérifier",
             "Rapport de référence", "Autopsy",
             "Artefact documenté dans le rapport.", "Information non disponible dans le document fourni.",
             "Ne pas déduire un contenu non documenté.", "À vérifier"),
            ("ART-002", "New Price List Encoded.TXT", "New Prices folder", "Encoded text", "À vérifier",
             "Rapport de référence", "Autopsy",
             "Artefact documenté dans le rapport.", "Information non disponible dans le document fourni.",
             "Le décodage ou son contenu n'est pas confirmé.", "À vérifier"),
            ("ART-003", "$I3TS6GA and $R3TS6GA", "Recycle Bin", "Recycle Bin metadata/file", "À vérifier",
             "Rapport de référence", "Autopsy",
             "Éléments Recycle Bin documentés.", "Information non disponible dans le document fourni.",
             "La correspondance exacte doit être vérifiée.", "À vérifier"),
            ("ART-004", "SAM", "Registry hive", "Registry hive", "À vérifier",
             "Rapport de référence", "Autopsy",
             "Ruche SAM identifiée.", "Information non disponible dans le document fourni.",
             "Interprétation limitée aux informations du rapport.", "À vérifier"),
            ("ART-005", "SYSTEM", "Registry hive", "Registry hive", "À vérifier",
             "Rapport de référence", "Autopsy",
             "Ruche SYSTEM identifiée.", "Information non disponible dans le document fourni.",
             "Interprétation limitée aux informations du rapport.", "À vérifier"),
            ("ART-006", "NewPrices.txt.lnk", "Shortcut file", "Windows shortcut", "À vérifier",
             "Rapport de référence", "Autopsy",
             "Raccourci documenté.", "Information non disponible dans le document fourni.",
             "La présence ne démontre pas l'exécution.", "À vérifier"),
            ("ART-007", "IDtheftrev.pdf", "À vérifier", "PDF", "À vérifier",
             "Rapport de référence", "À vérifier",
             "Fichier PDF mentionné, sans analyse de contenu.", "À vérifier — le contenu n'a pas été examiné.",
             "Ne pas inférer le contenu du document.", "À vérifier"),
        ]
        for a in artefacts:
            conn.execute(
                "INSERT INTO artefacts(investigation_id,artefact_id,name,original_path,category,file_type,"
                "timestamp,source,analysis_tool,description,interpretation,limitations,evidence_status,"
                "source_page,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (inv, a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8], a[9],
                 a[10] if len(a) > 10 else "À vérifier",
                 "À vérifier", "Rapport de référence", utcnow()),
            )

        hypotheses = [
            ("Activité potentiellement suspecte liée aux documents d'identité",
             "Potentialement suspecte liée aux documents d'identité.",
             "IDtheftrev.pdf est mentionné dans le rapport.", "",
             "À vérifier — aucune évaluation numérique fournie.",
             "Le contenu du PDF n'a pas été examiné."),
            ("Documents personnels ou matériel de recherche",
             "Les documents peuvent correspondre à des documents personnels ou à du matériel de recherche.",
             "À vérifier — éléments du rapport insuffisants.",
             "À vérifier — aucun élément contradictoire documenté.",
             "À vérifier — aucune évaluation numérique fournie.",
             "Données contextuelles et réseau absentes."),
        ]
        for h in hypotheses:
            conn.execute(
                "INSERT INTO hypotheses(investigation_id,title,description,supporting_evidence,"
                "contradicting_evidence,confidence,missing_information,created_at)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (inv, h[0], h[1], h[2], h[3], h[4], h[5], utcnow()),
            )
    conn.commit()
