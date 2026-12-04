PRAGMA user_version = 1;
PRAGMA foreign_keys = ON;
CREATE TABLE source (
    id TEXT PRIMARY KEY,
    revision TEXT NOT NULL,
    license TEXT NOT NULL,
    upstream TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE artifact_hash (
    sha256 TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    source_id TEXT NOT NULL REFERENCES source(id),
    assessment TEXT NOT NULL CHECK (assessment = 'listed'),
    PRIMARY KEY (sha256, source_id)
) WITHOUT ROWID;
