import sqlite3

def db(sql, args=()):
    con = sqlite3.connect("testpilot.db")
    try:
        with con:
            con.execute("create table if not exists runs(id integer primary key, url text, status text, data text)")
            cur = con.execute(sql, args)
            return cur.lastrowid if sql.startswith("insert") else cur.fetchall()
    finally:
        con.close()

