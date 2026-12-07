PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS investigators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'investigator',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    incident_date TEXT,
    investigator_name TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS image_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    stored_filename TEXT NOT NULL,
    image_format TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    sha256 TEXT,
    uploaded_at TEXT NOT NULL,
    segments_json TEXT,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS analysis_jobs (
    id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    status TEXT NOT NULL,
    progress INTEGER NOT NULL DEFAULT 0,
    stage TEXT NOT NULL,
    message TEXT,
    error TEXT,
    tools_json TEXT,
    result_json TEXT,
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    title TEXT,
    category TEXT,
    description TEXT,
    reported_at TEXT,
    discovered_at TEXT,
    affected_computer TEXT,
    reporting_user TEXT,
    priority TEXT,
    status TEXT,
    investigator_name TEXT,
    notes TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    evidence_name TEXT NOT NULL,
    evidence_type TEXT,
    source TEXT,
    file_format TEXT,
    acquisition_status TEXT,
    description TEXT,
    original_filename TEXT,
    file_size INTEGER,
    sha256 TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS custody_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    event_type TEXT,
    evidence_id TEXT,
    evidence_name TEXT,
    collected_by TEXT,
    transferred_by TEXT,
    received_by TEXT,
    event_time TEXT,
    location TEXT,
    action TEXT,
    condition TEXT,
    acknowledgement TEXT,
    notes TEXT,
    investigator_name TEXT,
    amends_record_id INTEGER,
    amendment_reason TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS acquisitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    filename TEXT,
    file_format TEXT,
    file_size INTEGER,
    sha256 TEXT,
    operator_name TEXT,
    acquisition_date TEXT,
    tool TEXT,
    method TEXT,
    status TEXT,
    metadata TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS integrity_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    evidence_id TEXT,
    original_filename TEXT,
    stored_filename TEXT,
    file_size INTEGER,
    calculated_sha256 TEXT,
    reference_sha256 TEXT,
    reference_source TEXT,
    recorded_sha256 TEXT,
    comparison_status TEXT,
    verification_date TEXT,
    investigator_name TEXT,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS system_information (
    investigation_id TEXT PRIMARY KEY,
    operating_system TEXT,
    computer_name TEXT,
    computer_identifier TEXT,
    windows_version TEXT,
    file_system TEXT,
    timezone TEXT,
    disk_partitions TEXT,
    volumes TEXT,
    total_image_size INTEGER,
    source_page TEXT,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS user_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    username TEXT NOT NULL,
    rid TEXT,
    sid TEXT,
    profile_path TEXT,
    account_type TEXT,
    related_artefacts TEXT,
    source_page TEXT,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS artefacts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    artefact_id TEXT NOT NULL,
    name TEXT NOT NULL,
    original_path TEXT,
    category TEXT,
    file_type TEXT,
    timestamp TEXT,
    source TEXT,
    analysis_tool TEXT,
    description TEXT,
    interpretation TEXT,
    limitations TEXT,
    evidence_status TEXT,
    source_page TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    event_date TEXT,
    event_time TEXT,
    artefact TEXT,
    event_type TEXT,
    event_source TEXT,
    interpretation TEXT,
    timestamp_category TEXT,
    source_page TEXT,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS network_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    timestamp TEXT,
    source_ip TEXT,
    destination_ip TEXT,
    protocol TEXT,
    port TEXT,
    domain TEXT,
    connection_info TEXT,
    source_page TEXT,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS hypotheses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    supporting_evidence TEXT,
    contradicting_evidence TEXT,
    confidence TEXT,
    missing_information TEXT,
    investigator_comments TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS hypothesis_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hypothesis_id INTEGER NOT NULL,
    artefact_id INTEGER,
    relation_type TEXT,
    source_reference TEXT,
    FOREIGN KEY(hypothesis_id) REFERENCES hypotheses(id)
);

CREATE TABLE IF NOT EXISTS analysis_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    section TEXT,
    title TEXT,
    result TEXT,
    source_reference TEXT,
    limitations TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS imported_documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT,
    original_filename TEXT,
    stored_filename TEXT,
    document_type TEXT,
    page_count INTEGER,
    extraction_status TEXT,
    notes TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS whitelist_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    label TEXT,
    source_filename TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS report_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT NOT NULL,
    report_type TEXT,
    filename TEXT,
    generated_by TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(investigation_id) REFERENCES investigations(id)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id TEXT,
    investigator_name TEXT,
    action TEXT NOT NULL,
    details TEXT,
    ip_address TEXT,
    created_at TEXT NOT NULL
);
