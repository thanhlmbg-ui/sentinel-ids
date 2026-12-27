from alembic import context
from app import models  # noqa: F401  (đăng ký bảng)
from app.db import Base, engine

def run(connection=None, **kw):
    context.configure(connection=connection, target_metadata=Base.metadata, render_as_batch=True, compare_type=True, **kw)
    with context.begin_transaction(): context.run_migrations()

if context.is_offline_mode(): run(url=str(engine.url), literal_binds=True)
else:
    with engine.connect() as c: run(c)
