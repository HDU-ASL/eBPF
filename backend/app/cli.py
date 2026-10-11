"""Explicit bootstrap for local/Compose admin and immutable default rule versions."""
import os
from backend.app.db import Session
from backend.app.domain.models import User,RuleVersion
from backend.app.detection.config import DEFAULT
from backend.app.security import hash_password
from sqlalchemy import select
def bootstrap():
    name=os.getenv("ADMIN_USERNAME","admin");password=os.getenv("ADMIN_PASSWORD")
    with Session.begin() as s:
        if not s.scalar(select(User).where(User.username==name)):
            if not password:raise RuntimeError("ADMIN_PASSWORD required for first bootstrap")
            s.add(User(username=name,password_hash=hash_password(password),role="admin"))
        for rid in ["DET-RS-01","DET-SF-01","DET-DX-01","DET-WX-01"]:
            if not s.get(RuleVersion,rid+":1"):s.add(RuleVersion(id=rid+":1",rule_id=rid,version=1,active=True,config=DEFAULT,regression={"status":"not_run"}))
    print('{"bootstrap":"persisted","credentials":"not logged"}')
if __name__=="__main__":bootstrap()
