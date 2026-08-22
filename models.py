from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Scan(db.Model):
    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(256), nullable=False, index=True)
    subject = db.Column(db.String(998), default="")
    from_address = db.Column(db.String(512), default="")
    to_address = db.Column(db.String(512), default="")
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    risk_level = db.Column(db.String(32), nullable=False, default="Low")
    spf_result = db.Column(db.String(64), default="none")
    dkim_result = db.Column(db.String(64), default="none")
    dmarc_result = db.Column(db.String(64), default="none")
    analysis_json = db.Column(db.Text, nullable=False, default="{}")
    claude_explanation = db.Column(db.Text, default="")
    raw_email = db.Column(db.Text, default="")
    created_at = db.Column(
        db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc)
    )

    def created_local(self) -> str:
        ts = self.created_at
        if ts is None:
            return ""
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return ts.strftime("%Y-%m-%d %H:%M UTC")
