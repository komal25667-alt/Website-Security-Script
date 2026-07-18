
import pandas as pd
import database
import sqlite3
from reportlab.pdfgen import canvas
from flask import send_file
import io
from flask import Flask, render_template, request, redirect, send_file , session, flash 
from werkzeug.security import generate_password_hash, check_password_hash
import requests
import time 
from flask import session
from datetime import datetime
app = Flask(__name__)
app.secret_key = "website_security_secret"
def check_website(url):
    try:
        start = time.time()
        response = requests.get(url, timeout=5)
        end = time.time()

        security_headers = [
            "content-security-policy",
            "strict-transport-security",
            "x-frame-options",
            "x-content-type-options"
        ]

        score = 0
        found_headers = {}

        for header in security_headers:
            value = response.headers.get(header, "Not Found")
            found_headers[header] = value

            if value != "Not Found":
                score += 25
        return {
            "status": response.status_code,
            "https": url.startswith("https://"),
            "server": response.headers.get("Server", "Not Found"),
            "response_time": round(end - start, 2),
            "headers": found_headers,
            "score": score
        }

    except Exception as e:
        return {
            "error": str(e)
        }
@app.route("/")
def home():
    if "user" not in session:
        return redirect("/Login")
    return render_template("index.html")
@app.route("/scan")
def scan_page():
    if "user" not in session:
        return redirect("/Login")
    return render_template("scan.html")
@app.route("/scan", methods=["POST"])
def scan():
    url = request.form["url"]
    result = check_website(url)
    now = datetime.now()
    scan_date = now.strftime("%d-%m-%Y")
    scan_time = now.strftime("%I:%M:%S %p")
    import os
    print("current folder:", os.getcwd())
    print("database path:", os.path.abspath("history.db"))
    conn = sqlite3.connect("history.db")
    cur = conn.cursor()
    cur.execute("""
    INSERT INTO history
    (website, status, https, server, response_time, score, scan_date, scan_time)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        url,
        result.get("status"),
        str(result.get("https")),
        result.get("server"),
        str(result.get("response_time")),
        result.get("score"),
        scan_date,
        scan_time
    ))
    conn.commit()
    conn.close()

    return render_template(
        "result.html",
        result=result,
        url=url
    )
@app.route("/download")
def download():
    if "user" not in session:
        return redirect("/Login")
    result = {
        "status": request.args.get("status"),
        "https": request.args.get("https"),
        "server": request.args.get("server"),
        "response_time": request.args.get("response_time"),
        "score": request.args.get("score")
    }

    pdf_name = "Security_Report.pdf"

    c = canvas.Canvas(pdf_name)

    c.setFont("Helvetica-Bold", 18)
    c.drawString(170, 800, "Website Security Report")

    c.setFont("Helvetica", 12)
    c.drawString(50, 760, f"Status Code: {result['status']}")
    c.drawString(50, 735, f"HTTPS: {result['https']}")
    c.drawString(50, 710, f"Server: {result['server']}")
    c.drawString(50, 685, f"Response Time: {result['response_time']} sec")
    c.drawString(50, 660, f"Security Score: {result['score']}/100")

    c.save()

    return send_file(pdf_name, as_attachment=True)
@app.route("/history")
def history():
    if "user" not in session:
        return redirect("/Login")
    search = request.args.get("search","")
    conn = sqlite3.connect("history.db")
    cur = conn.cursor()
    if search:
     cur.execute("select * from history where website like ? order by id desc",
                 ('%' + search + '%',)
                 )
    else:
        cur.execute("select * from history order by id desc")
    rows = cur.fetchall()
    cur.execute("select count(*) from history")
    total_scans = cur.fetchone()[0]
    cur.execute("select avg(score) from history")
    avg_score = cur.fetchone()[0] or 0
    cur.execute("select count(*) from history where score >= 75")
    secure_sites = cur.fetchone()[0]
    cur.execute("select count(*) from history where score <75")
    insecure_sites = cur.fetchone()[0]
    labels = [row[1] for row in rows]
    scores = [row[6] for row in rows]
    print("lables:", labels)
    print("scores:",scores)
    conn.close()
    return render_template("history.html",
                           rows=rows,
                             search=search,
                             total_scans=total_scans,
                             avg_score=round(avg_score,2),
                             secure_sites=secure_sites,
                             insecure_sites=insecure_sites,
                             labels=labels,
                             scores=scores
                             )
@app.route("/delete_history")
def delete_history():
    if "user" not in session:
        return redirect("/Login")
    conn = sqlite3.connect("history.db")
    cur = conn.cursor()
    cur.execute("delete from history")
    conn.commit()
    conn.close()
    return redirect("/history")
@app.route("/export")
def export():
    if "user" not in session:
        return redirect("/Login")
    conn = sqlite3.connect("history.db")
    df = pd.read_sql_query("select * from history",conn)
    conn.close()
    file_name = "Scan_history.csv"
    df.to_csv(file_name, index=False)
    return send_file(file_name, as_attachment=True)
@app.route("/delete/<int:id>")
def delete(id):
    if "user" not in session:
        return redirect("/Login")
    conn = sqlite3.connect("history.db")
    cur = conn.cursor()
    cur.execute("delete from history where id=?",(id,))
    conn.commit()
    conn.close()
    return redirect("/history")
@app.route("/register",methods=["GET","POST"])
def register():
    if request.method =="POST":
        name = request.form["name"]
        email = request.form["email"]
        password = request.form["password"]
        hashed_password = generate_password_hash(password)
        conn = sqlite3.connect("history.db")
        cur = conn.cursor()
        cur.execute("""
              insert into users(name, email, password)
                    values(?,?,?)
                    """,(name, email,hashed_password)
                     )
        conn.commit()
        conn.close()
        return redirect("/Login")
    return render_template("register.html")
@app.route("/Logout")
def logout():
    session.pop("user",None)
    return redirect("/Login")
@app.route("/profile")
def profile():
    if"user" not in session:
        return redirect("/Login")
    
    conn = sqlite3.connect("history.db")
    cur = conn.cursor()
    cur.execute(
        "select name, email, created_at from users where email=?",
        (session["user"],)
    )
    user = cur.fetchone()
    
    conn.close()
    print(user)
    if user is None:
        return "User not found"
    return render_template("profile.html",user=user)

@app.route("/edit_profile", methods=["GET", "POST"])
def edit_profile():
    if "user" not in session:
        return redirect("/Login")
    conn = sqlite3.connect("history.db")
    cur = conn.cursor()
    if request.method == "POST":
        name = request.form["name"]
        email = request.form["email"]
        cur.execute("""
            UPDATE users
            SET name=?, email=?
            WHERE email=?
        """, (name, email, session["user"]))
        conn.commit()
        session["user"] = email
        conn.close()
        return redirect("/profile")
    cur.execute("""
        SELECT name, email, created_at
        FROM users
        WHERE email=?
    """, (session["user"],))
    user = cur.fetchone()
    print("User:", user)
    conn.close()
    return render_template(
        "edit_profile.html",
        user=user
    )
@app.route("/change_password",methods=["GET","POST"])
def change_password():
    if"user" not in session:
        return redirect("/Login")
    if request.method == "POST":
        old_password = request.form["old_password"]
        new_password = request.form["confirm_password"]
        confirm_password = request.form["confirm_password"]
        conn = sqlite3.connect("history.db")
        cur = conn.cursor()
        cur.execute(
            "select password from users where email=?",
            (session["user"],)
        )
        user = cur.fetchone()
        if user is None:
            conn.close()
            return "user not found"
        if not check_password_hash(user[0],old_password):
            conn.close()
            return ("Current password is incorrect.", "danger")
        return redirect("/change_password")
        if new_password !=confirm_password:
            conn.close()
            flash("New passwords do not match.", "warning")
            return redirect("/change_password")
        hashed_password = generate_password_hash(new_password)
        cur.execute(
            "update users set password=? where email=?",
            (hashed_password, session["user"])
        ) 
        conn.commit()
        conn.close()
        return ("Password changed successfully!", "success")
    return render_template("change_password.html")
@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/Login")
    conn = sqlite3.connect("history.db")
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM users")
    total_users = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM history")
    total_scans = cur.fetchone()[0]
    cur.execute("SELECT AVG(score) FROM history")
    avg_score = cur.fetchone()[0] or 0
    cur.execute("SELECT COUNT(*) FROM history WHERE score>=75")
    secure_sites = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM history WHERE score>=75")
    insecure_sites = cur.fetchone()[0]
    cur.execute("""
                select website, score, scan_date, scan_time
                from history
                order by id DESC
                limit 5
                """)
    recent_scans = cur.fetchall()
    conn.close()
    return render_template(
        "dashboard.html",
        total_users=total_users,
        total_scans=total_scans,
        avg_score=round(avg_score,2),
        secure_sites=secure_sites,
        insecure_sites=insecure_sites,
        recent_scans=recent_scans
    )
@app.route("/Login", methods=["GET", "POST"])
def Login():

    if request.method == "POST":

        email = request.form["email"]
        password = request.form["password"]

        conn = sqlite3.connect("history.db")
        cur = conn.cursor()

        cur.execute(
            "SELECT * FROM users WHERE email=?",
            (email,)
        )

        user = cur.fetchone()
        conn.close()

        if user and check_password_hash(user[3], password):
            session["user"] = user[2]   # Store email in session
            return redirect("/dashboard")

        return "Invalid Email or Password"

    return render_template("login.html")
@app.route("/about")
def about():
    return render_template("about.html")
@app.route("/learn")
def learn():
    return render_template("learn.html")
@app.route("/contact")
def contact():
    return render_template("contact.html")
if __name__ == "__main__":
    app.run(debug=True)
