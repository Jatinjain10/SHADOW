import sqlite3
from pathlib import Path

DB = Path(__file__).resolve().parent.parent / "data" / "shadow.db"


def connect():
    DB.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def init_db():
    with connect() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS entities(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            category TEXT,
            risk TEXT,
            description TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS connections(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source INTEGER,
            target INTEGER,
            relationship TEXT,
            weight REAL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS events(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT,
            event_type TEXT,
            event_date TEXT,
            description TEXT
        );

        CREATE TABLE IF NOT EXISTS cases(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT,
            status TEXT DEFAULT 'Open',
            priority TEXT DEFAULT 'Medium',
            notes TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS evidence(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            sha256 TEXT NOT NULL UNIQUE,
            file_size INTEGER NOT NULL,
            packet_count INTEGER DEFAULT 0,
            total_bytes INTEGER DEFAULT 0,
            capture_start TEXT,
            capture_end TEXT,
            imported_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS packet_records(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            evidence_id INTEGER NOT NULL,
            packet_number INTEGER,
            timestamp REAL,
            packet_length INTEGER,
            protocol TEXT,
            source_ip TEXT,
            destination_ip TEXT,
            source_port INTEGER,
            destination_port INTEGER,
            dns_query TEXT,
            FOREIGN KEY(evidence_id) REFERENCES evidence(id)
                ON DELETE CASCADE
        );

        CREATE INDEX IF NOT EXISTS idx_packets_evidence
            ON packet_records(evidence_id);

        CREATE INDEX IF NOT EXISTS idx_packets_source
            ON packet_records(source_ip);

        CREATE INDEX IF NOT EXISTS idx_packets_destination
            ON packet_records(destination_ip);

        CREATE INDEX IF NOT EXISTS idx_packets_timestamp
            ON packet_records(timestamp);
        """)

        count = con.execute("SELECT COUNT(*) FROM entities").fetchone()[0]

        if count == 0:
            entities = [
                ("Orion Group","Organization","High","Synthetic demonstration entity"),
                ("Atlas Trading","Organization","Medium","Synthetic demonstration entity"),
                ("Nova Logistics","Organization","High","Synthetic demonstration entity"),
                ("Person A","Person","Low","Synthetic demonstration identity"),
                ("Person B","Person","Medium","Synthetic demonstration identity"),
                ("Company X","Organization","Low","Synthetic demonstration entity"),
                ("Person C","Person","High","Synthetic demonstration identity"),
                ("Research Unit","Organization","Low","Synthetic demonstration entity"),
                ("Person D","Person","Medium","Synthetic demonstration identity"),
            ]

            con.executemany(
                "INSERT INTO entities(name,category,risk,description) VALUES(?,?,?,?)",
                entities
            )

            links = [
                (1,2,"Association",3),(1,3,"Association",2),
                (1,4,"Professional",1),(2,5,"Professional",2),
                (3,6,"Association",1),(3,7,"Association",3),
                (5,7,"Association",1),(6,8,"Business",2),
                (8,9,"Professional",1),(4,9,"Association",1)
            ]

            con.executemany(
                "INSERT INTO connections(source,target,relationship,weight) VALUES(?,?,?,?)",
                links
            )

            events = [
                ("Initial record","Observation","2026-11-01","Synthetic event"),
                ("Connection identified","Association","2026-11-05","Synthetic event"),
                ("Data review","Review","2026-11-10","Synthetic event"),
                ("Pattern flagged","Analysis","2026-11-15","Synthetic event"),
                ("Follow-up review","Review","2026-11-20","Synthetic event")
            ]

            con.executemany(
                "INSERT INTO events(title,event_type,event_date,description) VALUES(?,?,?,?)",
                events
            )

            con.execute(
                "INSERT INTO cases(title,status,priority,notes) VALUES(?,?,?,?)",
                ("Demo investigation","Open","High","Synthetic demonstration case")
            )


def rows(query, params=()):
    with connect() as con:
        return [
            dict(r)
            for r in con.execute(query, params).fetchall()
        ]


def execute(query, params=()):
    with connect() as con:
        cur = con.execute(query, params)
        con.commit()
        return cur.lastrowid


def execute_many(query, values):
    with connect() as con:
        con.executemany(query, values)
        con.commit()
