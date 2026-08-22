from __future__ import annotations

import json
import logging

from flask import Flask, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import LoginManager, current_user, login_required, login_user, logout_user

from auth_ldap import AuthError, DirectoryUser, authenticate
from claude_explain import explain_findings
from config import Config
from email_analyzer import analyze_email
from models import Scan, db

login_manager = LoginManager()
login_manager.login_view = "login"
login_manager.login_message = "Sign in with your Active Directory account to continue."


def create_app() -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    db.init_app(app)
    login_manager.init_app(app)

    with app.app_context():
        db.create_all()

    app.logger.setLevel(logging.INFO)
    logging.getLogger("auth_ldap").setLevel(logging.INFO)
    if not logging.getLogger().handlers:
        logging.basicConfig(level=logging.INFO)

    app.logger.info(
        "Auth mode=%s LDAPS SIMPLE %s:%s base_dn=%s upn_suffix=%s cert_validate=%s",
        Config.AUTH_MODE,
        Config.LDAP_HOST,
        Config.LDAP_PORT,
        Config.LDAP_BASE_DN,
        Config.LDAP_UPN_SUFFIX,
        Config.LDAP_VALIDATE_CERT,
    )

    register_routes(app)
    return app


@login_manager.user_loader
def load_user(user_id: str):
    user = DirectoryUser.from_session(session.get("user_data"))
    if user and user.username == user_id:
        return user
    return None


def register_routes(app: Flask) -> None:
    @app.context_processor
    def inject_globals():
        return {
            "auth_mode": Config.AUTH_MODE,
            "ldap_domain": Config.LDAP_DOMAIN,
            "ldap_upn_suffix": Config.LDAP_UPN_SUFFIX,
        }

    def _read_raw_email() -> str:
        uploaded = request.files.get("eml_file")
        if uploaded and uploaded.filename:
            data = uploaded.read(Config.MAX_EMAIL_CHARS + 1)
            try:
                raw = data.decode("utf-8")
            except UnicodeDecodeError:
                raw = data.decode("latin-1")
        else:
            raw = request.form.get("raw_email") or ""
        return raw.strip()

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if current_user.is_authenticated:
            return redirect(url_for("index"))
        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            try:
                user = authenticate(Config, username, password)
            except AuthError as exc:
                current_app.logger.warning("Login denied user=%s reason=%s", username, exc)
                flash(str(exc), "danger")
                return render_template("login.html"), 401
            session["user_data"] = user.to_session()
            login_user(user)
            return redirect(request.args.get("next") or url_for("index"))
        return render_template("login.html")

    @app.route("/logout")
    def logout():
        logout_user()
        session.pop("user_data", None)
        flash("You have been signed out.", "info")
        return redirect(url_for("login"))

    @app.route("/")
    @login_required
    def index():
        recent = (
            Scan.query.filter_by(username=current_user.username)
            .order_by(Scan.created_at.desc())
            .limit(6)
            .all()
        )
        return render_template("analyze.html", recent=recent)

    @app.route("/analyze", methods=["POST"])
    @login_required
    def analyze():
        raw = _read_raw_email()
        if not raw:
            flash("Paste raw headers and body, or upload a .eml file.", "warning")
            return redirect(url_for("index"))
        if len(raw) > Config.MAX_EMAIL_CHARS:
            flash("Email is larger than the 1 MB paste limit.", "warning")
            return redirect(url_for("index"))

        analysis = analyze_email(raw)
        explanation = explain_findings(analysis)
        stored_raw = raw if len(raw) <= 400_000 else raw[:400_000] + "\n\n[truncated]"
        scan = Scan(
            username=current_user.username,
            subject=analysis["subject"][:998],
            from_address=(analysis["from_address"] or "")[:512],
            to_address=(analysis["to_address"] or "")[:512],
            risk_score=analysis["risk_score"],
            risk_level=analysis["risk_level"],
            spf_result=analysis["authentication"]["spf"],
            dkim_result=analysis["authentication"]["dkim"],
            dmarc_result=analysis["authentication"]["dmarc"],
            analysis_json=json.dumps(analysis),
            claude_explanation=explanation,
            raw_email=stored_raw,
        )
        db.session.add(scan)
        db.session.commit()
        return redirect(url_for("scan_detail", scan_id=scan.id))

    @app.route("/history")
    @login_required
    def history():
        page = max(1, request.args.get("page", 1, type=int))
        query = Scan.query.filter_by(username=current_user.username).order_by(
            Scan.created_at.desc()
        )
        pagination = query.paginate(page=page, per_page=20, error_out=False)
        return render_template("history.html", pagination=pagination)

    @app.route("/scans/<int:scan_id>")
    @login_required
    def scan_detail(scan_id: int):
        scan = Scan.query.filter_by(id=scan_id, username=current_user.username).first_or_404()
        analysis = json.loads(scan.analysis_json)
        return render_template("result.html", scan=scan, analysis=analysis)

    @app.route("/health")
    def health():
        return {"status": "ok", "app": "Phishing Email Analyzer"}


app = create_app()

if __name__ == "__main__":
    app.run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG)
