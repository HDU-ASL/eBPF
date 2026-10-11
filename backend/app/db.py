from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.app.config import database_url

engine = create_engine(database_url(), pool_pre_ping=True, pool_size=5, max_overflow=5)
Session = sessionmaker(engine, expire_on_commit=False)


def transaction():
    return Session.begin()
