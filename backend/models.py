from sqlalchemy import Column, Integer, String, Float, DateTime, JSON
from database import Base
import datetime

class ScanHistory(Base):
    __tablename__ = "scan_history"

    id = Column(Integer, primary_key=True, index=True)
    payload_type = Column(String, index=True)
    payload_content = Column(String)
    risk_score = Column(Float)
    risk_category = Column(String)
    evidence = Column(JSON)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)
