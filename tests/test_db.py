from sqlalchemy import text
from app.db import engine
from app.config import settings

print("URL:", engine.url.render_as_string(hide_password=True))
with engine.connect() as conn:
    print(conn.execute(text("select version()")).scalar())