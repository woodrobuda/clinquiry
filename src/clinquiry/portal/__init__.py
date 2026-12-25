"""Clinquiry Portal provider portal, ported from the 1999 rx20 Sapphire/Web servlets (ZIP C).

Flask + Jinja2 (autoescaped templates) on Clinquiry's SQLite schema. Handler map:

=====================  ==========================  ===========================
Legacy servlet         Route                       Procedure(s)
=====================  ==========================  ===========================
login_S                GET/POST /login             ver_log, get_user_name
loginconfirm_S         GET /welcome                get_user_name
(client-side logout)   POST /logout                server-side session delete
main_S                 GET /                       avaiblelist, get_patient_name
AvialPatientList_S     GET /patients/available     avaiblelist
AppointmentList_S /    GET /appointments           appointmentlist
  control_buttons_S
Reqbyprovider_S        GET /patients/requested     filteredlist
PatientInfo_S (7 tabs) GET /patient/<id>/<tab>     get_patient_info, getdemographics
queryselect_S /        GET /query                  avaiblelist (name filter)
  querymiddle_S
doc_id_S               GET /me                     get_user_name
help / loginhelp       GET /help, /help/login      (static)
=====================  ==========================  ===========================
"""
from __future__ import annotations

import hmac
import secrets
from datetime import date
from typing import Any

from flask import Flask, abort, g, redirect, render_template, request, session, url_for

from ..core import BadRequest, Forbidden, NotFound
from ..service import Clinquiry
from . import procedures as proc

MIN_SECRET_LENGTH = 32


def create_app(database: str, secret_key: str, cookie_secure: bool = True) -> Flask:
    if not secret_key or len(secret_key) < MIN_SECRET_LENGTH:
        raise ValueError(f"portal secret key must be at least {MIN_SECRET_LENGTH} characters")
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=secret_key,
        SESSION_COOKIE_NAME="clinquiry_portal",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=cookie_secure,
        MAX_CONTENT_LENGTH=64 * 1024,
        TEMPLATES_AUTO_RELOAD=False,
    )
    store = Clinquiry(database)
    app.extensions["clinquiry_store"] = store

    def csrf_token() -> str:
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def load_user_and_check_csrf() -> Any:
        g.user = proc.resolve_session(store, session.get("sid"))
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            expected = session.get("csrf", "")
            if not expected or not hmac.compare_digest(sent, expected):
                abort(400, "CSRF token missing or invalid")
        public = {"login", "help", "login_help", "static"}
        if g.user is None and request.endpoint not in public:
            return redirect(url_for("login"))
        return None

    @app.after_request
    def security_headers(response: Any) -> Any:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        if cookie_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.errorhandler(NotFound)
    def not_found(_exc: Exception) -> Any:
        return render_template("error.html", message="Not found."), 404

    @app.errorhandler(Forbidden)
    def forbidden(_exc: Exception) -> Any:
        return render_template("error.html", message="Not permitted."), 403

    @app.errorhandler(BadRequest)
    def bad_request(exc: Exception) -> Any:
        return render_template("error.html", message=str(exc)), 400

    @app.route("/login", methods=["GET", "POST"])
    def login() -> Any:
        error = None
        if request.method == "POST":
            username = request.form.get("username", "")[:64]
            password = request.form.get("password", "")
            user = proc.ver_log(store, username, password)
            if user:
                session.clear()
                session["sid"] = proc.open_session(store, user["user_id"])
                session["csrf"] = secrets.token_urlsafe(32)
                return redirect(url_for("welcome"))
            error = "Login failed. Check your user name and password."
        return render_template("login.html", error=error), (401 if error else 200)

    @app.post("/logout")
    def logout() -> Any:
        proc.close_session(store, session.get("sid"), g.user["username"])
        session.clear()
        return redirect(url_for("login"))

    @app.get("/welcome")
    def welcome() -> Any:
        return render_template("welcome.html", me=proc.get_user_name(store, g.user["username"]))

    @app.get("/")
    def main() -> Any:
        today = date.today().isoformat()
        return render_template("main.html", me=proc.get_user_name(store, g.user["username"]),
                               patients=proc.avaiblelist(store, g.user["username"]),
                               appointments=proc.appointmentlist(store, g.user["username"], today), today=today)

    @app.get("/patients/available")
    def available() -> Any:
        return render_template("patient_list.html", title="Available patients",
                               patients=proc.avaiblelist(store, g.user["username"]))

    @app.get("/patients/requested")
    def requested() -> Any:
        last = request.args.get("last_name", "")[:50]
        return render_template("patient_list.html", title="My requested patients", filter_value=last,
                               show_filter=True, patients=proc.filteredlist(store, g.user["username"], last))

    @app.get("/appointments")
    def appointments() -> Any:
        day = request.args.get("date") or None
        return render_template("appointments.html", day=day,
                               appointments=proc.appointmentlist(store, g.user["username"], day))

    @app.get("/patient/<int:patient_id>/<tab>")
    def patient(patient_id: int, tab: str) -> Any:
        if tab == "demographics":
            demo = proc.getdemographics(store, g.user["username"], patient_id)
            return render_template("patient.html", tab=tab, tabs=["demographics", *proc.TABS],
                                   patient=demo, demographics=demo, records=[])
        if tab not in proc.TABS:
            abort(404)
        info = proc.get_patient_info(store, g.user["username"], patient_id, tab)
        return render_template("patient.html", tab=tab, tabs=["demographics", *proc.TABS],
                               patient=info["patient"], demographics=None, records=info["records"])

    @app.get("/query")
    def query() -> Any:
        first = request.args.get("first_name", "")[:50]
        last = request.args.get("last_name", "")[:50]
        results = None
        if first or last:
            results = store.search_patients(g.user["username"], first_name=first, last_name=last, limit=100)
        return render_template("query.html", first=first, last=last, results=results)

    @app.get("/me")
    def me() -> Any:
        return render_template("me.html", me=proc.get_user_name(store, g.user["username"]))

    @app.get("/help")
    def help() -> Any:  # noqa: A001 - route name mirrors legacy page
        return render_template("help.html")

    @app.get("/help/login")
    def login_help() -> Any:
        return render_template("loginhelp.html")

    return app
