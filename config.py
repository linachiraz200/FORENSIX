import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.path.join(BASE_DIR, "database", "forensix.sqlite3")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
EXPORT_FOLDER = os.path.join(BASE_DIR, "exports")
REPORT_FOLDER = os.path.join(BASE_DIR, "reports")
MAX_CONTENT_LENGTH = int(
    os.environ.get("FORENSIX_MAX_UPLOAD_BYTES", str(8 * 1024**4))
)
ALLOWED_EXTENSIONS = {
    "pdf", "csv", "json", "txt", "sha256", "hash", "log", "e01", "raw", "dd", "img", "aff",
    "png", "jpg", "jpeg"
}
IMAGE_EXTENSIONS = {"e01", "raw", "dd", "img"}
