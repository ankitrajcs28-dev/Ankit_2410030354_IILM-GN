from validators import validate_registration
from flask import Flask, render_template, redirect, url_for, request, flash
import sqlite3
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
import bcrypt
from datetime import datetime
import matplotlib.pyplot as plt
import io
import base64
import pandas as pd
app = Flask(__name__)
app.config['SECRET_KEY'] = 'supersecretkey'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
db = SQLAlchemy(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# ----------------------
# DATABASE MODELS
# ----------------------

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.LargeBinary, nullable=False)
    failed_attempts = db.Column(db.Integer, default=0)
    is_locked = db.Column(db.Boolean, default=False)

class ActivityLog(db.Model):
    __tablename__ = 'activity_log'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100))
    action = db.Column(db.String(200))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# ----------------------
# ROUTES
# ----------------------

@app.route('/')
def home():
    return redirect(url_for('login'))

# REGISTER
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == "POST":
       email = request.form.get("username")
       password = request.form.get("password")

       errors = validate_registration(email, password, User)

       if errors["email"] or errors["password"]:
          return render_template(
            "register.html",
            email_errors=errors["email"],
            password_errors=errors["password"]
          )

       hashed_password = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())

       new_user = User(username=email, password=hashed_password)
       db.session.add(new_user)
       db.session.commit()

       flash("Registration successful. Please login.")
       return redirect(url_for("login"))
    
    return render_template('register.html')

# LOGIN
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        user = User.query.filter_by(username=username).first()

        if user:
            if user.is_locked:
                flash("Account is locked due to multiple failed login attempts.")
                return redirect(url_for('login'))

            if bcrypt.checkpw(password.encode('utf-8'), user.password):
                print("login successful")
                user.failed_attempts = 0
                db.session.commit()

                login_user(user)

                log = ActivityLog(username=username, action="Successful Login")
                db.session.add(log)
                db.session.commit()

                return redirect(url_for('dashboard'))
            else:
              user.failed_attempts += 1
              remaining_attempts = 5 - user.failed_attempts

              log = ActivityLog(username=username, action="Failed Login Attempt")
              db.session.add(log)

              if user.failed_attempts >= 5:
                 user.is_locked = True
                 db.session.add(ActivityLog(username=username, action="Account Locked"))
                 db.session.commit()
                 flash("Account locked due to multiple failed attempts.")
              else:
                db.session.commit()
                flash(f"Invalid credentials. {remaining_attempts} attempts remaining.")

        else:
            flash("User does not exist.")

    return render_template('login.html')

# DASHBOARD (Protected)
@app.route("/dashboard")
def dashboard():
    logs = ActivityLog.query.order_by(ActivityLog.timestamp.desc()).limit(20).all()

    data = []
    for log in logs:
        data.append({
        "username": log.username,
        "action": log.action,
        "timestamp": log.timestamp
    })

    df = pd.DataFrame(data)

    if df.empty:
       return render_template("dashboard.html", metrics=None)


    
     # Metrics
    total_attempts = len(df)
    failed_attempts = len(df[df["action"].str.contains("Failed", na=False)])
    success_attempts = len(df[df["action"].str.contains("Successful", na=False)])
    anomalies = 0
    # ---------- Chart 1: Success vs Failed ----------
    status_counts = df["action"].value_counts()
    plt.figure()
    status_counts.plot(kind="bar")
    plt.title("Login Status Distribution")
    plt.xlabel("Status")
    plt.ylabel("Count")
    img1 = io.BytesIO()
    plt.savefig(img1, format="png")
    img1.seek(0)
    chart1 = base64.b64encode(img1.getvalue()).decode()
    plt.close()
    # ---------- Chart 2: Activity Over Time ----------
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    activity = df.groupby(df["timestamp"].dt.date).size()
    plt.figure()
    activity.plot()
    plt.title("Login Activity Over Time")
    plt.xlabel("Date")
    plt.ylabel("Attempts")
    img2 = io.BytesIO()
    plt.savefig(img2, format="png")
    img2.seek(0)
    chart2 = base64.b64encode(img2.getvalue()).decode()
    plt.close()
    metrics = {
        "total": total_attempts,
        "failed": failed_attempts,
        "success": success_attempts,
        "anomalies": anomalies
    }
    return render_template(
        "dashboard.html",
        metrics=metrics,
        chart1=chart1,
        chart2=chart2,
            logs=logs,
        failed_attempts=failed_attempts
        )
    

# LOGOUT
@app.route('/logout')
@login_required
def logout():
    log = ActivityLog(username=current_user.username, action="Logged Out")
    db.session.add(log)
    db.session.commit()

    logout_user()
    return redirect(url_for('login'))

# ----------------------

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)

