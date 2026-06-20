"""Quick connectivity smoke test against crt.sh PostgreSQL."""
import time
import psycopg
from psycopg.rows import dict_row

QUERY = """
SELECT ca.NAME, ci.NAME_VALUE, ctle.ENTRY_TIMESTAMP
FROM ct_log_entry ctle
JOIN certificate c ON c.ID = ctle.CERTIFICATE_ID
JOIN certificate_identity ci ON ci.CERTIFICATE_ID = c.ID
JOIN ca ON ci.ISSUER_CA_ID = ca.ID
WHERE reverse(lower(ci.NAME_VALUE)) LIKE reverse(lower('%.ai'))
ORDER BY ctle.ENTRY_TIMESTAMP DESC
LIMIT 3
"""

print("Connecting to crt.sh...")
t0 = time.time()
conn = psycopg.connect(
    "host=crt.sh port=5432 dbname=certwatch user=guest connect_timeout=15",
    row_factory=dict_row,
)
print(f"Connected in {time.time() - t0:.1f}s")
with conn.cursor() as cur:
    cur.execute("SET statement_timeout = '30s'")
    cur.execute(QUERY)
    rows = cur.fetchall()
print(f"Got {len(rows)} rows in {time.time() - t0:.1f}s")
for row in rows:
    print(f"  {row['name_value']}  {row['entry_timestamp']}")
conn.close()
