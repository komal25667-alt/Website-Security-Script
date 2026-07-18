import sqlite3
conn = sqlite3.connect("history.db")
cur = conn.cursor()
cur.execute("""
    CREATE TABLE IF NOT EXISTS history(
               id integer primary key autoincrement,
                website text,
                status integer,
                https text,
                server text,
                response_time text,
                score integer,
                scan_date text,
                scan_time text
                )
                """)
cur.execute("""
            CREATE TABLE IF NOT EXISTS USERS(
            id integer primary key autoincrement,
            name text not null,
            email text unique not null,
            password text not null,
            created_at timestamp default current_timestamp
            )
            """)
conn.commit()
conn.close()
print("History table created successfully")