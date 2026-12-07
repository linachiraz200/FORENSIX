import io
import json
import tempfile
import types
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock, patch

import config
import fitz

_test_root = tempfile.TemporaryDirectory(prefix="forensix-tests-")
config.DATABASE = str(Path(_test_root.name) / "database.sqlite3")
config.UPLOAD_FOLDER = str(Path(_test_root.name) / "uploads")
config.EXPORT_FOLDER = str(Path(_test_root.name) / "exports")
config.REPORT_FOLDER = str(Path(_test_root.name) / "reports")

from app import app
from database.db import get_db, utcnow
from forensic.hypothesis_engine import generate_hypotheses
from forensic.image_pipeline import (
    detect_image_format,
    detect_tools,
    expand_ewf_to_raw,
    extract_with_tsk,
)
from forensic.timeline import build_timeline_data


class SupportingDocumentImportTests(unittest.TestCase):
    def setUp(self):
        self.investigation_id = f"TEST-{uuid.uuid4().hex}"
        self.digest = "A" * 64
        conn = get_db()
        now = utcnow()
        conn.execute(
            """INSERT INTO investigations(id,title,status,created_at,updated_at)
            VALUES(?,?,'active',?,?)""",
            (self.investigation_id, "Supporting import test", now, now),
        )
        conn.execute(
            """INSERT INTO image_sources(investigation_id,original_filename,stored_filename,
            image_format,file_size,sha256,uploaded_at) VALUES(?,?,?,?,?,?,?)""",
            (self.investigation_id, "evidence.raw", "evidence.raw", "RAW", 1024,
             self.digest, now),
        )
        conn.commit()
        conn.close()
        self.client = app.test_client()
        self.client.post("/login", data={"username": "admin", "password": "admin123"})
        self.client.get(f"/cases/{self.investigation_id}/select")

    def upload(self, filename, content):
        body = content if isinstance(content, bytes) else content.encode("utf-8")
        response = self.client.post(
            "/import",
            data={"document": (io.BytesIO(body), filename)},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200, response.data)
        return response

    def test_reference_hash_requires_explicit_target_match(self):
        self.upload("wrong-target.sha256", f"{self.digest}  unrelated.raw\n")
        self.upload("unlabelled.txt", f"{self.digest}  evidence.raw\n")
        conn = get_db()
        self.assertEqual(
            conn.execute(
                "SELECT COUNT(*) FROM integrity_checks WHERE investigation_id=?",
                (self.investigation_id,),
            ).fetchone()[0],
            0,
        )
        conn.close()

        self.upload("evidence.sha256", f"{self.digest}  evidence.raw\n")
        self.upload("mismatch.sha256", f"{'B' * 64}  evidence.raw\n")
        conn = get_db()
        statuses = {
            row["comparison_status"]
            for row in conn.execute(
                "SELECT comparison_status FROM integrity_checks WHERE investigation_id=?",
                (self.investigation_id,),
            )
        }
        conn.close()
        self.assertEqual(statuses, {"MATCH", "MISMATCH"})

    def test_network_and_whitelist_files_are_parsed(self):
        network_csv = (
            "timestamp,source_ip,destination_ip,protocol\n"
            "2026-01-01T00:00:00Z,192.0.2.1,198.51.100.2,TCP\n"
            "2026-01-01T00:01:00Z,,198.51.100.3,UDP\n"
        )
        self.upload("network.csv", network_csv)
        network_json = json.dumps({
            "network_events": [{
                "time": "2026-01-02T00:00:00Z",
                "src_ip": "192.0.2.2",
                "dst_ip": "198.51.100.4",
            }]
        })
        self.upload("network.json", network_json)
        self.upload("whitelist.csv", f"SHA256,Filename\n{'B' * 64},known.exe\n")

        conn = get_db()
        network_count = conn.execute(
            "SELECT COUNT(*) FROM network_events WHERE investigation_id=?",
            (self.investigation_id,),
        ).fetchone()[0]
        whitelist = conn.execute(
            "SELECT sha256,label FROM whitelist_entries WHERE investigation_id=?",
            (self.investigation_id,),
        ).fetchone()
        conn.close()
        self.assertEqual(network_count, 2)
        self.assertEqual(whitelist["sha256"], "B" * 64)
        self.assertEqual(whitelist["label"], "known.exe")

    def test_autopsy_timeline_csv_imports_and_displays_only_supported_times(self):
        csv_content = (
            "Date/Time,Data Source,Event Type,Path,Description\n"
            "2026-03-01T10:00:00Z,Windows,FILE_CREATED,"
            "C:\\Users\\analyst\\Documents\\actual.txt,Timestamp with explicit UTC\n"
            "2026-03-01 10:15:00,Windows,FILE_MODIFIED,"
            "C:\\Users\\analyst\\Documents\\later.txt,Timezone not present\n"
        )

        self.upload("autopsy_timeline.csv", csv_content)

        conn = get_db()
        imported = conn.execute(
            """SELECT event_date,event_time,artefact,event_type,event_source,
            interpretation FROM timeline_events
            WHERE investigation_id=? ORDER BY event_date,event_time,id""",
            (self.investigation_id,),
        ).fetchall()
        document = conn.execute(
            """SELECT extraction_status,notes FROM imported_documents
            WHERE investigation_id=? AND original_filename=?""",
            (self.investigation_id, "autopsy_timeline.csv"),
        ).fetchone()
        conn.execute(
            """INSERT INTO timeline_events(investigation_id,event_date,event_time,artefact,
            event_type,event_source,timestamp_category) VALUES(?,?,?,?,?,?,?)""",
            (self.investigation_id, "2026-03-01", "09:00:00 UTC", "/image-derived.txt",
             "File system", "Métadonnées du système de fichiers (pytsk3)",
             "Filesystem creation metadata"),
        )
        conn.commit()
        conn.close()
        self.assertEqual(len(imported), 2)
        self.assertTrue(all(row["event_source"].startswith("Autopsy CSV:") for row in imported))
        self.assertEqual(imported[0]["artefact"], "C:\\Users\\analyst\\Documents\\actual.txt")
        self.assertIn("10:00:00 UTC", imported[0]["event_time"])
        self.assertIn("10:15:00", imported[1]["event_time"])
        self.assertEqual(document["extraction_status"], "Analysé")
        self.assertIn("non placés sur l'axe", document["notes"])

        response = self.client.get("/interpretation")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Chronologie interactive", response.data)
        self.assertIn(b"Horodatages conserv\xc3\xa9s, non plac\xc3\xa9s sur l'axe", response.data)
        encoded_events = response.data.split(
            b"window.forensixTimelineEvents = ", 1
        )[1].split(b";", 1)[0]
        events = json.loads(encoded_events.decode("utf-8"))
        self.assertEqual(
            [event["title"] for event in events],
            ["/image-derived.txt", "C:\\Users\\analyst\\Documents\\actual.txt"],
        )
        unplaced = json.loads(
            response.data.split(b"window.forensixUnplacedTimelineEvents = ", 1)[1]
            .split(b";", 1)[0].decode("utf-8")
        )
        self.assertEqual(len(unplaced), 1)
        self.assertEqual(unplaced[0]["title"], "C:\\Users\\analyst\\Documents\\later.txt")
        timeline_export = self.client.get("/export/timeline")
        self.assertEqual(timeline_export.status_code, 200)
        self.assertIn(b"actual.txt", timeline_export.data)
        self.assertIn(b"later.txt", timeline_export.data)

    def test_malformed_documents_are_retained_with_parser_errors(self):
        self.upload("broken.pdf", b"not a PDF")
        self.upload("broken.json", "{")
        conn = get_db()
        documents = conn.execute(
            """SELECT extraction_status FROM imported_documents
            WHERE investigation_id=? ORDER BY id""",
            (self.investigation_id,),
        ).fetchall()
        conn.close()
        self.assertEqual(len(documents), 2)
        self.assertTrue(all("échec de l'analyse automatique" in row["extraction_status"].lower() for row in documents))

    def test_pdf_report_handles_unicode_and_includes_imported_network_data(self):
        conn = get_db()
        conn.execute(
            "UPDATE image_sources SET original_filename=? WHERE investigation_id=?",
            ("evidence—image.raw", self.investigation_id),
        )
        conn.execute(
            """INSERT INTO incidents(investigation_id,incident_id,title,category,description,
            created_at) VALUES(?,?,?,?,?,?)""",
            (self.investigation_id, "INC-PDF-01", "Incident PDF sentinel",
             "Accès non autorisé", "Contexte consigné du cas PDF.", utcnow()),
        )
        conn.execute(
            """INSERT INTO acquisitions(investigation_id,filename,file_format,file_size,sha256,
            operator_name,acquisition_date,tool,method,status,metadata,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (self.investigation_id, "acquisition-pdf-sentinel.raw", "RAW", 1024,
             self.digest, "Test investigator", utcnow(), "FORENSIX test", "Lecture seule",
             "Image importée", "{}", utcnow()),
        )
        conn.execute(
            """INSERT INTO network_events(investigation_id,timestamp,source_ip,destination_ip,
            protocol,source_page) VALUES(?,?,?,?,?,?)""",
            (self.investigation_id, "2026-01-01T12:31:00Z", "192.0.2.9",
             "198.51.100.9", "TCP", "network.csv"),
        )
        conn.execute(
            """INSERT INTO timeline_events(investigation_id,event_date,event_time,artefact,
            event_type,timestamp_category,event_source) VALUES(?,?,?,?,?,?,?)""",
            (self.investigation_id, "2026-01-01", "12:30:00 UTC", "/sample.txt",
             "File system", "Filesystem modification metadata", "pytsk3 file-system metadata"),
        )
        conn.execute(
            """INSERT INTO artefacts(investigation_id,artefact_id,name,original_path,category,
            file_type,timestamp,source,evidence_status,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (self.investigation_id, "AUTO-000001", "sample.pf", "/Windows/Prefetch/sample.pf",
             "Prefetch (file presence)", "File", "", "Disk image via pytsk3",
             "file presence only", utcnow()),
        )
        conn.execute(
            """INSERT INTO hypotheses(investigation_id,title,description,supporting_evidence,
            contradicting_evidence,confidence,missing_information,created_at)
            VALUES(?,?,?,?,?,?,?,?)""",
            (self.investigation_id, "Historical note", "External context", "Document only",
             "", "Not assessed", "Verify", utcnow()),
        )
        conn.execute(
            """INSERT INTO analysis_jobs(id,investigation_id,status,stage,message,result_json,created_at,finished_at)
            VALUES(?,?,?,?,?,?,?,?)""",
            (uuid.uuid4().hex, self.investigation_id, "completed_with_warnings", "complete",
             "Analyse terminée avec une limitation.",
             json.dumps({
                 "processing_backend": "pyewf -> fichier RAW temporaire -> pytsk3",
                 "filesystem_analysis": {"filesystems_opened": 1, "files_indexed": 1},
                 "warnings": ["Le décodage des ruches n'est pas intégré."],
             }),
             utcnow(), utcnow()),
        )
        conn.commit()
        conn.close()

        generated = self.client.post("/report/generate")
        self.assertEqual(generated.status_code, 302)
        preview = self.client.get(generated.headers["Location"])
        self.assertEqual(preview.status_code, 200)
        pdf_response = self.client.get(generated.headers["Location"] + "/file")
        self.assertEqual(pdf_response.status_code, 200)
        with fitz.open(stream=pdf_response.data, filetype="pdf") as document:
            text = "\n".join(page.get_text() for page in document)
        preview.close()
        pdf_response.close()
        self.assertIn("evidence--image.raw", text)
        self.assertIn("Incident PDF sentinel", text)
        self.assertIn("acquisition-pdf-sentinel.raw", text)
        self.assertIn("192.0.2.9", text)
        self.assertIn("Paires temporellement proches : 1", text)
        self.assertIn("Une proximité temporelle ne prouve", text)
        self.assertIn("/sample.txt", text)
        self.assertIn("Répartition des entrées observées par catégorie", text)
        self.assertIn("Hypothèses fondées sur les éléments observés", text)
        self.assertIn("Fichiers Prefetch disponibles pour examen", text)
        self.assertIn("Hypothèses issues de documents externes", text)
        self.assertIn("Historical note", text)
        self.assertIn("Rapport d'analyse automatisée d'image", text)
        self.assertIn("Méthode : lecture E01 par pyewf", text)
        self.assertIn("Limitation détectée", text)
        self.assertIn("Conclusion fondée sur les résultats", text)
        self.assertIn("Généré le", text)

    def test_pdf_reports_are_fresh_and_isolated_between_investigations(self):
        other_id = f"PDF-{uuid.uuid4().hex}"
        now = utcnow()
        conn = get_db()
        conn.execute(
            """INSERT INTO investigations(id,title,status,created_at,updated_at)
            VALUES(?,?,'processed',?,?)""",
            (other_id, "Second PDF case", now, now),
        )
        conn.execute(
            """INSERT INTO image_sources(investigation_id,original_filename,stored_filename,
            image_format,file_size,sha256,uploaded_at) VALUES(?,?,?,?,?,?,?)""",
            (other_id, "case-b-image.E01", "case-b-image.E01", "E01", 2048,
             "B" * 64, now),
        )
        for case_id, marker, filename, digest, image_format in (
            (self.investigation_id, "CASE_A_ONLY", "case-a-image.raw",
             self.digest, "RAW"),
            (other_id, "CASE_B_ONLY", "case-b-image.E01", "B" * 64, "E01"),
        ):
            conn.execute(
                """UPDATE image_sources SET original_filename=?,stored_filename=?,
                image_format=? WHERE investigation_id=?""",
                (filename, filename, image_format, case_id),
            )
            conn.execute(
                """INSERT INTO incidents(investigation_id,incident_id,title,description,created_at)
                VALUES(?,?,?,?,?)""",
                (case_id, f"INC-{marker}", marker, f"Description {marker}", now),
            )
            conn.execute(
                """INSERT INTO analysis_jobs(id,investigation_id,status,stage,message,
                result_json,tools_json,created_at,finished_at)
                VALUES(?,?,'completed_with_warnings','complete','Analyse terminée',?,?,?,?)""",
                (f"JOB-{marker}", case_id,
                 json.dumps({"processing_backend": "pytsk3 en lecture seule",
                             "filesystem_analysis": {"filesystems_opened": 1,
                                                     "files_indexed": 1},
                             "warnings": [f"Limitation {marker}"]}),
                 "{}", now, now),
            )
            conn.execute(
                """INSERT INTO acquisitions(investigation_id,filename,file_format,file_size,
                sha256,tool,method,status,metadata,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (case_id, f"acquisition-{marker}", image_format, 1024, digest,
                 "FORENSIX test", "Lecture seule", f"Statut {marker}", "{}", now),
            )
            conn.execute(
                """INSERT INTO artefacts(investigation_id,artefact_id,name,original_path,
                category,file_type,timestamp,source,evidence_status,created_at)
                VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (case_id, f"ART-{marker}", marker, f"/{marker}.txt",
                 "Prefetch (file presence)", "File", "", "Disk image via pytsk3",
                 "file presence only", now),
            )
            conn.execute(
                """INSERT INTO timeline_events(investigation_id,event_date,event_time,artefact,
                event_type,timestamp_category,event_source)
                VALUES(?,?,?,?,?,?,?)""",
                (case_id, "2026-04-03", "10:00:00 UTC", f"/{marker}.txt",
                 "File system", "Filesystem creation metadata",
                 "Métadonnées du système de fichiers (pytsk3)"),
            )
        conn.commit()
        conn.close()

        first_response = self.client.post("/report/generate")
        self.assertEqual(first_response.status_code, 302)
        first_report_id = int(first_response.headers["Location"].rstrip("/").split("/")[-1])
        first_download = self.client.get(
            f"/reports/{first_report_id}/file?download=1"
        )
        self.assertEqual(first_download.status_code, 200)
        self.assertEqual(first_download.mimetype, "application/pdf")
        self.assertIn("attachment", first_download.headers.get("Content-Disposition", ""))
        with fitz.open(stream=first_download.data, filetype="pdf") as document:
            first_text = "\n".join(page.get_text() for page in document)
        self.assertIn("CASE_A_ONLY", first_text)
        self.assertIn("/CASE_A_ONLY.txt", first_text)
        self.assertIn("acquisition-CASE_A_ONLY", first_text)
        self.assertNotIn("CASE_B_ONLY", first_text)
        first_download.close()

        conn = get_db()
        conn.execute(
            "UPDATE incidents SET title=? WHERE investigation_id=?",
            ("CASE_A_UPDATED", self.investigation_id),
        )
        conn.commit()
        conn.close()
        refreshed_response = self.client.post("/report/generate")
        self.assertEqual(refreshed_response.status_code, 302)
        refreshed_report_id = int(
            refreshed_response.headers["Location"].rstrip("/").split("/")[-1]
        )
        self.assertNotEqual(refreshed_report_id, first_report_id)
        refreshed_download = self.client.get(
            f"/reports/{refreshed_report_id}/file?download=1"
        )
        with fitz.open(stream=refreshed_download.data, filetype="pdf") as document:
            refreshed_text = "\n".join(page.get_text() for page in document)
        self.assertIn("CASE_A_UPDATED", refreshed_text)
        self.assertNotIn("CASE_B_ONLY", refreshed_text)
        refreshed_download.close()
        original_download = self.client.get(f"/reports/{first_report_id}/file")
        with fitz.open(stream=original_download.data, filetype="pdf") as document:
            original_text = "\n".join(page.get_text() for page in document)
        self.assertIn("CASE_A_ONLY", original_text)
        self.assertNotIn("CASE_A_UPDATED", original_text)
        original_download.close()

        selected = self.client.get(f"/cases/{other_id}/select")
        self.assertEqual(selected.status_code, 302)
        second_response = self.client.post("/report/generate")
        self.assertEqual(second_response.status_code, 302)
        second_report_id = int(second_response.headers["Location"].rstrip("/").split("/")[-1])
        self.assertNotEqual(second_report_id, first_report_id)
        second_download = self.client.get(f"/reports/{second_report_id}/file?download=1")
        self.assertEqual(second_download.status_code, 200)
        with fitz.open(stream=second_download.data, filetype="pdf") as document:
            second_text = "\n".join(page.get_text() for page in document)
        self.assertIn("CASE_B_ONLY", second_text)
        self.assertIn("/CASE_B_ONLY.txt", second_text)
        self.assertIn("acquisition-CASE_B_ONLY", second_text)
        self.assertNotIn("CASE_A_ONLY", second_text)
        second_download.close()
        self.assertEqual(
            self.client.get(f"/reports/{first_report_id}/file").status_code, 404
        )

    def test_ewf_expansion_reads_in_bounded_chunks_and_closes_handle(self):
        content = b"0123456789"
        handle = types.SimpleNamespace(
            open=Mock(),
            get_media_size=Mock(return_value=len(content)),
            read_buffer_at_offset=Mock(
                side_effect=lambda size, offset: content[offset:offset + size]
            ),
            close=Mock(),
        )
        pyewf = types.SimpleNamespace(
            glob=Mock(return_value=["evidence.E01"]),
            handle=Mock(return_value=handle),
        )

        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "temporary.raw"
            with (
                patch("forensic.image_pipeline.load_python_module",
                      return_value=(pyewf, None)),
                patch("forensic.image_pipeline.shutil.disk_usage",
                      return_value=types.SimpleNamespace(free=len(content) + 64 * 1024 * 1024)),
                patch("forensic.image_pipeline.CHUNK_SIZE", 4),
            ):
                expanded_size = expand_ewf_to_raw(Path("evidence.E01"), destination)

            self.assertEqual(expanded_size, len(content))
            self.assertEqual(destination.read_bytes(), content)
            self.assertEqual(
                [call.args for call in handle.read_buffer_at_offset.call_args_list],
                [(4, 0), (4, 4), (2, 8)],
            )
            handle.close.assert_called_once_with()

    def test_ewf_expansion_reports_insufficient_space_and_closes_handle(self):
        handle = types.SimpleNamespace(
            open=Mock(),
            get_media_size=Mock(return_value=1024),
            read_buffer_at_offset=Mock(),
            close=Mock(),
        )
        pyewf = types.SimpleNamespace(
            glob=Mock(return_value=["evidence.E01"]),
            handle=Mock(return_value=handle),
        )

        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "temporary.raw"
            with (
                patch("forensic.image_pipeline.load_python_module",
                      return_value=(pyewf, None)),
                patch("forensic.image_pipeline.shutil.disk_usage",
                      return_value=types.SimpleNamespace(free=1024)),
            ):
                with self.assertRaisesRegex(OSError, "Espace temporaire insuffisant"):
                    expand_ewf_to_raw(Path("evidence.E01"), destination)

            self.assertFalse(destination.exists())
            handle.close.assert_called_once_with()

    def test_investigation_stage_pages_render(self):
        for route in (
            "/", "/incident", "/identification", "/preservation",
            "/acquisition", "/analysis", "/interpretation", "/report", "/import",
        ):
            with self.subTest(route=route):
                response = self.client.get(route)
                self.assertEqual(response.status_code, 200, response.data[:500])

    def test_completed_image_analysis_redirects_to_extracted_evidence(self):
        job_id = uuid.uuid4().hex
        now = utcnow()
        conn = get_db()
        conn.execute(
            """INSERT INTO analysis_jobs(id,investigation_id,status,progress,stage,message,
            tools_json,result_json,created_at,finished_at) VALUES(?,?, 'completed',100,'complete',
            'Analyse terminée','{}',?,?,?)""",
            (job_id, self.investigation_id,
             json.dumps({"filesystem_analysis": {
                 "available": False,
                 "message": "pytsk3 blocked by application control",
             }}), now, now),
        )
        conn.execute(
            """INSERT INTO artefacts(investigation_id,artefact_id,name,original_path,category,
            file_type,timestamp,source,evidence_status,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (self.investigation_id, "AUTO-000001", "observed.txt", "/observed.txt",
             "File system", "File", "", "Disk image via pytsk3", "Allocated", now),
        )
        conn.commit()
        conn.close()

        job_page = self.client.get(f"/jobs/{job_id}")
        analysis_page = self.client.get("/analysis")

        self.assertEqual(job_page.status_code, 200)
        self.assertIn(b'data-case-url="/analysis"', job_page.data)
        self.assertEqual(analysis_page.status_code, 200)
        self.assertIn(b"observed.txt", analysis_page.data)
        self.assertIn(b"pytsk3 blocked by application control", analysis_page.data)

    def test_incident_view_shows_visual_summary_and_documented_context(self):
        conn = get_db()
        conn.execute(
            """INSERT INTO incidents(investigation_id,incident_id,title,category,description,
            affected_computer,priority,status,notes,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (self.investigation_id, "INC-01", "Incident documenté",
             "Unusual system activity", "Description source", "POSTE-01",
             "À confirmer", "À vérifier", "Note source", utcnow()),
        )
        conn.commit()
        conn.close()

        response = self.client.get("/incident")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"incident-hero-visual", response.data)
        self.assertIn(b"incident-process-flow", response.data)
        self.assertIn("Activité système inhabituelle".encode("utf-8"), response.data)
        self.assertIn("distinct des données extraites".encode("utf-8"), response.data)

    def test_identification_dashboard_uses_active_image_results(self):
        other_id = f"OTHER-{uuid.uuid4().hex}"
        now = utcnow()
        conn = get_db()
        conn.execute(
            """INSERT INTO artefacts(investigation_id,artefact_id,name,original_path,category,
            file_type,timestamp,source,evidence_status,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (self.investigation_id, "AUTO-001", "observed.txt", "/observed.txt",
             "File", "TXT", "", "Disk image via pytsk3", "allocated", now),
        )
        conn.execute(
            """INSERT INTO timeline_events(investigation_id,event_date,event_time,artefact,
            event_type,timestamp_category,event_source) VALUES(?,?,?,?,?,?,?)""",
            (self.investigation_id, "2026-01-01", "12:00:00 UTC", "/observed.txt",
             "File system", "Filesystem modification metadata", "pytsk3 file-system metadata"),
        )
        conn.execute(
            """INSERT INTO analysis_results(investigation_id,section,title,result,source_reference,
            limitations,created_at) VALUES(?,?,?,?,?,?,?)""",
            (self.investigation_id, "Identification", "Detected partitions",
             json.dumps({
                 "image_format": "RAW",
                 "file_size": 1024,
                 "sha256": self.digest,
                 "partitions": [
                     {"name": "Partition 1", "table": "GPT", "filesystem": "NTFS",
                      "size_bytes": 512, "start_offset": 0, "filesystem_details": "NTFS"},
                     {"name": "Partition 2", "table": "GPT", "filesystem": "UNKNOWN",
                      "size_bytes": 512, "start_offset": 512, "filesystem_details": ""},
                 ],
             }),
             "evidence.raw", "", now),
        )
        conn.execute(
            """INSERT INTO investigations(id,title,status,created_at,updated_at)
            VALUES(?,?,'active',?,?)""",
            (other_id, "Other case", now, now),
        )
        conn.execute(
            """INSERT INTO artefacts(investigation_id,artefact_id,name,original_path,category,
            file_type,timestamp,source,evidence_status,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (other_id, "OTHER-001", "unrelated.bin", "/unrelated.bin",
             "File", "BIN", "", "Disk image via pytsk3", "allocated", now),
        )
        conn.execute(
            """INSERT INTO timeline_events(investigation_id,event_date,event_time,artefact,
            event_type,timestamp_category,event_source) VALUES(?,?,?,?,?,?,?)""",
            (other_id, "2026-01-02", "12:00:00 UTC", "/unrelated.bin",
             "File system", "Filesystem modification metadata", "pytsk3 file-system metadata"),
        )
        conn.commit()
        conn.close()

        response = self.client.get("/identification")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"evidence.raw", response.data)
        self.assertIn(b"Fichiers</small><b>1</b>", response.data)
        self.assertIn(b"Partitions</small><b>2</b>", response.data)
        self.assertIn(b"Syst\xc3\xa8mes de fichiers</small><b>1</b>", response.data)
        self.assertIn(b"M\xc3\xa9tadonn\xc3\xa9es temporelles</small><b>1</b>", response.data)
        self.assertNotIn(b"unrelated.bin", response.data)

    def test_acquisition_dashboard_shows_real_image_hash_and_pipeline_details(self):
        now = utcnow()
        job_id = uuid.uuid4().hex
        pipeline_result = {
            "image_format": "RAW",
            "processing_backend": "pytsk3 sur image RAW en lecture seule",
            "warnings": ["Avertissement issu du résultat du pipeline."],
            "partitions": [
                {"index": 1, "table": "GPT", "name": "Partition 1",
                 "filesystem": "NTFS", "start_offset": 0, "size_bytes": 512},
                {"index": 2, "table": "GPT", "name": "Partition 2",
                 "filesystem": "UNKNOWN", "start_offset": 512, "size_bytes": 512},
            ],
        }
        conn = get_db()
        conn.execute(
            """INSERT INTO analysis_jobs(id,investigation_id,status,progress,stage,message,
            result_json,created_at,started_at,finished_at)
            VALUES(?,?,'completed_with_warnings',100,'complete','Analyse terminée avec une limitation.',
            ?,?,?,?)""",
            (job_id, self.investigation_id, json.dumps(pipeline_result),
             now, now, now),
        )
        conn.execute(
            """INSERT INTO acquisitions(investigation_id,filename,file_format,file_size,sha256,
            operator_name,acquisition_date,tool,method,status,metadata,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (self.investigation_id, "evidence.raw", "RAW", 1024, self.digest,
             "FORENSIX", now, "pytsk3", "Lecture seule", "Hash calculé",
             json.dumps({"partitions": pipeline_result["partitions"]}), now),
        )
        conn.commit()
        conn.close()

        response = self.client.get("/acquisition")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"evidence.raw", response.data)
        self.assertIn(self.digest.encode("ascii"), response.data)
        self.assertIn(b"Processus de traitement", response.data)
        self.assertIn(b"Empreinte inscrite au journal du traitement", response.data)
        self.assertIn(b"pytsk3 sur image RAW en lecture seule", response.data)
        self.assertIn(b"NTFS", response.data)
        self.assertIn(b"Syst\xc3\xa8mes reconnus</small><b>NTFS</b>", response.data)
        self.assertIn(b"Avertissement issu du r\xc3\xa9sultat du pipeline.", response.data)
        self.assertNotIn(b"Pipeline termin\xc3\xa9 sans avertissement", response.data)

    def test_timeline_correlates_only_timezone_aware_events_within_window(self):
        filesystem_events = [
            {
                "id": 1, "event_date": "2026-01-01", "event_time": "12:00:00 UTC",
                "artefact": "/files/near.txt", "timestamp_category": "Filesystem creation metadata",
                "event_source": "pytsk3 file-system metadata",
            },
            {
                "id": 2, "event_date": "2026-01-01", "event_time": "12:10:00 UTC",
                "artefact": "/files/far.txt", "timestamp_category": "Filesystem creation metadata",
                "event_source": "pytsk3 file-system metadata",
            },
        ]
        network_events = [
            {
                "id": 1, "timestamp": "2026-01-01T12:04:00Z",
                "source_ip": "192.0.2.1", "destination_ip": "198.51.100.1",
            },
            {
                "id": 2, "timestamp": "2026-01-01T12:00:00",
                "source_ip": "192.0.2.2", "destination_ip": "198.51.100.2",
            },
        ]

        result = build_timeline_data(filesystem_events, network_events)

        self.assertEqual(len(result["correlations"]), 1)
        self.assertEqual(result["correlations"][0]["filesystem_event_id"], 1)
        self.assertEqual(result["correlations"][0]["difference_seconds"], 240)
        self.assertEqual(result["unplaced_network_events"], 1)
        self.assertIn("aucun lien causal n'est établi", result["correlations"][0]["interpretation"].lower())

    def test_interpretation_timeline_renders_real_events_in_chronological_order(self):
        conn = get_db()
        conn.execute(
            """INSERT INTO timeline_events(investigation_id,event_date,event_time,artefact,
            event_type,timestamp_category,event_source) VALUES(?,?,?,?,?,?,?)""",
            (self.investigation_id, "2026-03-01", "12:10:00 UTC", "/later.txt",
             "File system", "Filesystem modification metadata", "pytsk3 file-system metadata"),
        )
        conn.execute(
            """INSERT INTO timeline_events(investigation_id,event_date,event_time,artefact,
            event_type,timestamp_category,event_source) VALUES(?,?,?,?,?,?,?)""",
            (self.investigation_id, "2026-03-01", "12:00:00 UTC", "/earlier.txt",
             "File system", "Filesystem creation metadata", "pytsk3 file-system metadata"),
        )
        conn.execute(
            """INSERT INTO network_events(investigation_id,timestamp,source_ip,destination_ip,
            protocol,source_page) VALUES(?,?,?,?,?,?)""",
            (self.investigation_id, "2026-03-01T12:05:00Z", "192.0.2.10",
             "198.51.100.10", "TCP", "network.csv"),
        )
        conn.commit()
        conn.close()

        response = self.client.get("/interpretation")

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"id=\"timelineZoomIn\"", response.data)
        self.assertIn(b"id=\"timelineZoomOut\"", response.data)
        self.assertIn(b"id=\"timelineEventList\"", response.data)
        encoded_events = response.data.split(
            b"window.forensixTimelineEvents = ", 1
        )[1].split(b";", 1)[0]
        events = json.loads(encoded_events.decode("utf-8"))
        self.assertEqual(
            [event["title"] for event in events],
            ["/earlier.txt", "192.0.2.10 → 198.51.100.10", "/later.txt"],
        )

    def test_hypotheses_are_limited_to_observed_artifact_presence(self):
        hypotheses = generate_hypotheses([{
            "id": 9,
            "artefact_id": "AUTO-000009",
            "name": "sample.pf",
            "original_path": "/Windows/Prefetch/sample.pf",
            "category": "Prefetch (file presence)",
            "source": "Disk image via pytsk3",
        }])

        self.assertEqual(len(hypotheses), 1)
        self.assertEqual(hypotheses[0]["confidence"], "Faible")
        self.assertEqual(hypotheses[0]["supporting_evidence"][0]["record_id"], 9)
        self.assertIn("ne prouve pas l'exécution", hypotheses[0]["description"])
        self.assertEqual(hypotheses[0]["contradictory_evidence"], [])

    def test_image_format_detection_uses_signature_and_supported_raw_extensions(self):
        with tempfile.TemporaryDirectory() as directory:
            e01_path = Path(directory) / "evidence.e01"
            e01_path.write_bytes(b"EVF\x09\r\n\xff\x00" + b"\x00" * 8)
            raw_path = Path(directory) / "evidence.dd"
            raw_path.write_bytes(b"raw data")
            unknown_path = Path(directory) / "evidence.bin"
            unknown_path.write_bytes(b"raw data")

            self.assertEqual(detect_image_format(e01_path), "E01")
            self.assertEqual(detect_image_format(raw_path), "RAW")
            self.assertEqual(detect_image_format(unknown_path), "UNKNOWN")

    def test_analysis_uses_sleuth_kit_fallback_when_pytsk3_cannot_load(self):
        body_file = (
            "0|/Windows/Prefetch/SAMPLE.PF|123|r/rwxr-xr-x|0|0|12|0|"
            "1700000000|1700000000|0\n"
        )
        process = Mock(stdout=io.StringIO(body_file))
        process.wait.return_value = 0
        process.poll.return_value = 0
        with (
            patch("forensic.image_pipeline.load_python_module",
                  return_value=(None, "blocked by application control")),
            patch("forensic.image_pipeline.shutil.which",
                  return_value=r"C:\ApprovedTools\fls.exe"),
            patch("forensic.image_pipeline.subprocess.Popen", return_value=process) as popen,
        ):
            result = extract_with_tsk(
                Path("fixture.raw"), "RAW", self.investigation_id, None,
                [{"index": 2, "start_offset": 1024 * 512, "sector_size": 512,
                  "filesystem": "NTFS"}],
            )

        self.assertTrue(result["available"])
        self.assertEqual(result["artifacts"], 1)
        self.assertIn("Sleuth Kit fls", result["message"])
        command = popen.call_args.args[0]
        self.assertEqual(command[command.index("-o") + 1], "1024")
        conn = get_db()
        artifact = conn.execute(
            """SELECT name,original_path,category,source,analysis_tool
            FROM artefacts WHERE investigation_id=? ORDER BY id DESC LIMIT 1""",
            (self.investigation_id,),
        ).fetchone()
        conn.close()
        self.assertEqual(artifact["name"], "SAMPLE.PF")
        self.assertEqual(artifact["category"], "Prefetch (file presence)")
        self.assertEqual(artifact["source"], "Disk image analysis")
        self.assertEqual(artifact["analysis_tool"], "Sleuth Kit fls")
        analysis_page = self.client.get("/analysis")
        self.assertEqual(analysis_page.status_code, 200)
        self.assertIn(b"SAMPLE.PF", analysis_page.data)
        self.assertIn(b"artifactChartFallback", analysis_page.data)

    def test_unavailable_parsers_return_clear_warning_without_artifacts(self):
        with (
            patch("forensic.image_pipeline.load_python_module",
                  return_value=(None, "blocked by application control")),
            patch("forensic.image_pipeline.shutil.which", return_value=None),
        ):
            result = extract_with_tsk(
                Path("fixture.raw"), "RAW", self.investigation_id, None, [],
            )

        self.assertFalse(result["available"])
        self.assertEqual(result["artifacts"], 0)
        self.assertIn("fls n'est pas installé ou autorisé", result["message"])
        conn = get_db()
        artifact_count = conn.execute(
            "SELECT COUNT(*) FROM artefacts WHERE investigation_id=?",
            (self.investigation_id,),
        ).fetchone()[0]
        conn.close()
        self.assertEqual(artifact_count, 0)

    def test_detected_python_parser_must_import_successfully(self):
        with (
            patch("forensic.image_pipeline.load_python_module",
                  return_value=(None, "blocked by application control")),
            patch("forensic.image_pipeline.shutil.which", return_value=None),
        ):
            tools = detect_tools()

        self.assertFalse(tools["Bibliothèque Python — pytsk3"])
        self.assertFalse(tools["Exécutable Sleuth Kit — fls"])

    def test_interpretation_is_scoped_to_the_selected_investigation(self):
        other_id = f"OTHER-{uuid.uuid4().hex}"
        conn = get_db()
        now = utcnow()
        conn.execute(
            """INSERT INTO timeline_events(investigation_id,event_date,event_time,artefact,
            event_type,timestamp_category,event_source) VALUES(?,?,?,?,?,?,?)""",
            (self.investigation_id, "2026-01-01", "10:00:00 UTC", "/current-case-only.txt",
             "File system", "Filesystem creation metadata", "pytsk3 file-system metadata"),
        )
        conn.execute(
            """INSERT INTO artefacts(investigation_id,artefact_id,name,original_path,category,
            file_type,timestamp,source,evidence_status,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (self.investigation_id, "CURRENT-001", "current-case-only.bin", "/current-case-only.bin",
             "File", "BIN", "", "Disk image via pytsk3", "allocated", now),
        )
        conn.execute(
            """INSERT INTO investigations(id,title,status,created_at,updated_at)
            VALUES(?,?,'active',?,?)""",
            (other_id, "Other case", now, now),
        )
        conn.execute(
            """INSERT INTO timeline_events(investigation_id,event_date,event_time,artefact,
            event_type,timestamp_category,event_source) VALUES(?,?,?,?,?,?,?)""",
            (other_id, "2026-02-01", "10:00:00 UTC", "/other-case-only.txt",
             "File system", "Filesystem creation metadata", "pytsk3 file-system metadata"),
        )
        conn.execute(
            """INSERT INTO artefacts(investigation_id,artefact_id,name,original_path,category,
            file_type,timestamp,source,evidence_status,created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (other_id, "OTHER-001", "other-case-only.bin", "/other-case-only.bin",
             "File", "BIN", "", "Disk image via pytsk3", "allocated", now),
        )
        conn.commit()
        conn.close()

        response = self.client.get(f"/cases/{other_id}/select")
        self.assertEqual(response.status_code, 302)
        response = self.client.get("/interpretation")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"/other-case-only.txt", response.data)
        self.assertNotIn(b"/current-case-only.txt", response.data)
        response = self.client.get("/analysis")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"other-case-only.bin", response.data)
        self.assertNotIn(b"current-case-only.bin", response.data)

    def test_timeline_tracks_selected_raw_or_e01_investigation(self):
        other_id = f"E01-{uuid.uuid4().hex}"
        now = utcnow()
        conn = get_db()
        conn.execute(
            """INSERT INTO timeline_events(investigation_id,event_date,event_time,artefact,
            event_type,event_source,timestamp_category,source_page)
            VALUES(?,?,?,?,?,?,?,?)""",
            (self.investigation_id, "2026-04-01", "09:00:00 UTC", "/raw-only.txt",
             "File system", "Métadonnées du système de fichiers (pytsk3)",
             "Filesystem creation metadata", "evidence.raw"),
        )
        conn.execute(
            """INSERT INTO investigations(id,title,status,created_at,updated_at)
            VALUES(?,?,'processed',?,?)""",
            (other_id, "E01 investigation", now, now),
        )
        conn.execute(
            """INSERT INTO image_sources(investigation_id,original_filename,stored_filename,
            image_format,file_size,sha256,uploaded_at) VALUES(?,?,?,?,?,?,?)""",
            (other_id, "evidence.E01", "evidence.E01", "E01", 2048, self.digest, now),
        )
        conn.execute(
            """INSERT INTO timeline_events(investigation_id,event_date,event_time,artefact,
            event_type,event_source,timestamp_category,source_page)
            VALUES(?,?,?,?,?,?,?,?)""",
            (other_id, "2026-04-02", "11:00:00 UTC", "/e01-only.txt",
             "File system", "Métadonnées du système de fichiers (pytsk3)",
             "Filesystem modification metadata", "evidence.E01"),
        )
        conn.commit()
        conn.close()

        raw_response = self.client.get("/interpretation")
        self.assertEqual(raw_response.status_code, 200)
        self.assertIn(b"evidence.raw", raw_response.data)
        raw_payload = json.loads(
            raw_response.data.split(b"window.forensixTimelineEvents = ", 1)[1]
            .split(b";", 1)[0].decode("utf-8")
        )
        self.assertEqual([event["title"] for event in raw_payload], ["/raw-only.txt"])
        self.assertEqual(raw_payload[0]["source_file"], "evidence.raw")
        self.assertNotIn(b"/e01-only.txt", raw_response.data)

        selected = self.client.get(f"/cases/{other_id}/select")
        self.assertEqual(selected.status_code, 302)
        e01_response = self.client.get("/interpretation")
        self.assertEqual(e01_response.status_code, 200)
        self.assertIn(b"evidence.E01", e01_response.data)
        e01_payload = json.loads(
            e01_response.data.split(b"window.forensixTimelineEvents = ", 1)[1]
            .split(b";", 1)[0].decode("utf-8")
        )
        self.assertEqual([event["title"] for event in e01_payload], ["/e01-only.txt"])
        self.assertEqual(e01_payload[0]["source_file"], "evidence.E01")
        self.assertNotIn(b"/raw-only.txt", e01_response.data)

    def test_unsupported_image_extension_is_reported_without_creating_a_case(self):
        conn = get_db()
        before = conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]
        conn.close()

        response = self.client.post(
            "/investigations/new",
            data={"image": (io.BytesIO(b"unsupported"), "disk.vhd")},
            content_type="multipart/form-data",
            follow_redirects=True,
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Formats pris en charge : E01, RAW, DD et IMG.", response.data)
        conn = get_db()
        after = conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]
        conn.close()
        self.assertEqual(after, before)


if __name__ == "__main__":
    unittest.main()
