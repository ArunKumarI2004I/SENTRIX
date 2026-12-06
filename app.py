import os
from functools import wraps
from analyzer.engine import analyze_message
import pandas as pd
from pathlib import Path
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)


from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)
from werkzeug.security import check_password_hash

app = Flask(
    __name__,
    template_folder="dashboard/templates",
    static_folder="dashboard/static"
)

# Set a secret key through the SENTRIX_SECRET_KEY environment variable.
import secrets

app.secret_key = os.environ.get("SENTRIX_SECRET_KEY") or secrets.token_hex(32)

# Temporary demonstration account.
# Replace this with database-backed users in the next stage.
DEMO_USERS = {
    "admin": {
        "password_hash": os.environ.get("SENTRIX_ADMIN_HASH", ""),
        "role": "Administrator"
    }
}

# Temporary in-memory investigation storage
INVESTIGATIONS = {}

# Simple case ID counter
CASE_COUNTER = 1


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped_view


def role_required(*allowed_roles):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped_view(*args, **kwargs):
            if session.get("role") not in allowed_roles:
                return "Access denied", 403
            return view(*args, **kwargs)
        return decorator_wrapper(wrapped_view)
    return decorator


def decorator_wrapper(view):
    return view


@app.route("/", methods=["GET", "POST"])
def login():
    if "username" in session:
        return redirect(url_for("console"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = DEMO_USERS.get(username)

        if user and user["password_hash"] and check_password_hash(
            user["password_hash"], password
        ):
            session.clear()
            session["username"] = username
            session["role"] = user["role"]
            return redirect(url_for("console"))

        flash("Invalid username or password.")

    return render_template("login.html")


@app.route("/console")
@login_required
def console():
    return render_template(
        "console.html",
        username=session["username"],
        role=session["role"]
    )


@app.route("/investigate", methods=["GET", "POST"])
@login_required
def investigate():
    global CASE_COUNTER

    result = None
    case_id = None

    if request.method == "POST":
        sender = request.form.get("sender", "")
        reply_to = request.form.get("reply_to", "")
        subject = request.form.get("subject", "")
        body = request.form.get("body", "")

        urls = [
            url.strip()
            for url in request.form.get("urls", "").splitlines()
            if url.strip()
        ]

        result = analyze_message(
            sender=sender,
            reply_to=reply_to,
            subject=subject,
            body=body,
            urls=urls
        )

        case_id = f"CASE-{CASE_COUNTER:04d}"
        CASE_COUNTER += 1

        INVESTIGATIONS[case_id] = {
            "case_id": case_id,
            "analyst": session["username"],
            "sender": sender,
            "reply_to": reply_to,
            "subject": subject,
            "body": body,
            "urls": urls,
            "risk_score": result.risk_score,
            "risk_level": result.risk_level,
            "evidence_coverage": result.evidence_coverage,
            "recommendation": result.recommendation,
            "findings": [
                {
                    "code": finding.code,
                    "category": finding.category,
                    "severity": finding.severity,
                    "description": finding.description,
                    "evidence": finding.evidence
                }
                for finding in result.findings
            ],
            "decision": "Pending",
            "notes": ""
        }

    return render_template(
        "investigate.html",
        result=result,
        case_id=case_id,
        username=session.get("username"),
        role=session.get("role")
    )

@app.route("/threat-indicators")
@login_required
def threat_indicators():
    indicators = [
        {
            "code": "INVALID_SENDER",
            "category": "Email Identity",
            "severity": "High",
            "description": "Sender address is missing or invalid."
        },
        {
            "code": "REPLY_TO_MISMATCH",
            "category": "Email Identity",
            "severity": "Medium",
            "description": "Sender and Reply-To domains differ."
        },
        {
            "code": "URGENCY_LANGUAGE",
            "category": "Email Content",
            "severity": "Low",
            "description": "Message contains urgency-related language."
        },
        {
            "code": "SENSITIVE_ACTION_REQUEST",
            "category": "Email Content",
            "severity": "Low",
            "description": "Message requests an account or payment-related action."
        },
        {
            "code": "IP_BASED_URL",
            "category": "URL Analysis",
            "severity": "Medium",
            "description": "URL uses an IP address instead of a domain name."
        },
        {
            "code": "URL_AT_SYMBOL",
            "category": "URL Analysis",
            "severity": "High",
            "description": "URL authority contains an @ symbol."
        },
        {
            "code": "LONG_HOSTNAME",
            "category": "URL Analysis",
            "severity": "Low",
            "description": "URL hostname exceeds the configured length threshold."
        }
    ]

    return render_template(
        "threat_indicators.html",
        indicators=indicators,
        username=session["username"],
        role=session["role"]
    )


@app.route("/analytics")
@login_required
def analytics():
    results_path = Path("datasets/evaluation_results.csv")

    if not results_path.exists():
        return render_template(
            "analytics.html",
            evaluation=None,
            username=session["username"],
            role=session["role"]
        )

    df = pd.read_csv(results_path).fillna("")

    actual = df["label"]
    predicted = df["predicted_label"]

    matrix = confusion_matrix(
        actual,
        predicted,
        labels=["legitimate", "phishing"]
    )

    evaluation = {
        "total": len(df),
        "accuracy": round(accuracy_score(actual, predicted) * 100, 1),
        "precision": round(
            precision_score(actual, predicted, pos_label="phishing",
                            zero_division=0) * 100, 1
        ),
        "recall": round(
            recall_score(actual, predicted, pos_label="phishing",
                         zero_division=0) * 100, 1
        ),
        "f1": round(
            f1_score(actual, predicted, pos_label="phishing",
                     zero_division=0) * 100, 1
        ),
        "tn": int(matrix[0][0]),
        "fp": int(matrix[0][1]),
        "fn": int(matrix[1][0]),
        "tp": int(matrix[1][1]),
        "false_positives": df[
            (df["label"] == "legitimate") &
            (df["predicted_label"] == "phishing")
        ].to_dict("records"),
        "false_negatives": df[
            (df["label"] == "phishing") &
            (df["predicted_label"] == "legitimate")
        ].to_dict("records"),
        "risk_distribution": (
            df["risk_level"].value_counts().to_dict()
        )
    }

    return render_template(
        "analytics.html",
        evaluation=evaluation,
        username=session["username"],
        role=session["role"]
    )

@app.route("/admin")
@role_required("Administrator")
def admin():
    users = [
        {
            "username": username,
            "role": details["role"],
            "status": "Active"
        }
        for username, details in DEMO_USERS.items()
    ]

    roles = [
        {
            "name": "Administrator",
            "description": "Full system and access management."
        },
        {
            "name": "SOC Analyst",
            "description": "Email investigation and evidence review."
        },
        {
            "name": "Viewer",
            "description": "Read-only dashboard and report access."
        }
    ]

    permissions = {
        "Administrator": ["Overview", "Investigation", "Threat Indicators",
                          "Analytics", "Access Management"],
        "SOC Analyst": ["Overview", "Investigation", "Threat Indicators",
                        "Analytics"],
        "Viewer": ["Overview", "Threat Indicators", "Analytics"]
    }

    return render_template(
        "admin.html",
        users=users,
        roles=roles,
        permissions=permissions,
        username=session["username"],
        role=session["role"]
    )


@app.route("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax"
    )
    app.run(debug=False)
