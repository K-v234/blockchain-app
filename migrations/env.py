import os

from alembic import context

from shadowchain.db import make_engine, metadata

engine = make_engine(os.environ["DATABASE_URL"])
with engine.connect() as connection:
    context.configure(connection=connection, target_metadata=metadata)
    with context.begin_transaction():
        context.run_migrations()
