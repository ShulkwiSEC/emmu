import os, sqlite3
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB = os.path.join(ROOT,'data','scans.db')
print('DB path:', DB)
print('exists:', os.path.exists(DB))
if os.path.exists(DB):
    con = sqlite3.connect(DB)
    cur = con.cursor()
    try:
        cur.execute("SELECT id, name, status FROM analysis_campaigns WHERE lower(name) LIKE '%fbreakableflask%'")
        rows = cur.fetchall()
        print('matches:', len(rows))
        for r in rows:
            print(r)
    except Exception as e:
        print('error querying:', e)
    con.close()
