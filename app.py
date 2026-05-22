from flask import Flask, render_template, request, redirect, session, flash
from flask_bcrypt import Bcrypt
import sqlite3
import re

app = Flask(__name__)
app.secret_key = 'supersecretkey'

bcrypt = Bcrypt(app)

# -----------------------------
# DATABASE CONNECTION
# -----------------------------
def get_db_connection():
    conn = sqlite3.connect('users.db')
    conn.row_factory = sqlite3.Row
    return conn

# -----------------------------
# CREATE USERS TABLE
# -----------------------------
def create_table():
    conn = get_db_connection()

    conn.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    ''')

    conn.commit()
    conn.close()

create_table()

# -----------------------------
# HOME ROUTE
# -----------------------------
@app.route('/')
def home():
    return redirect('/login')

# -----------------------------
# REGISTER ROUTE
# -----------------------------
@app.route('/register', methods=['GET', 'POST'])
def register():

    if request.method == 'POST':

        username = request.form['username'].strip()
        email = request.form['email'].strip()
        password = request.form['password']

        # -----------------------------
        # INPUT VALIDATION
        # -----------------------------

        if len(username) < 3:
            flash('Username must be at least 3 characters', 'danger')
            return redirect('/register')

        email_pattern = r'^[\w\.-]+@[\w\.-]+\.\w+$'

        if not re.match(email_pattern, email):
            flash('Invalid email address', 'danger')
            return redirect('/register')

        if len(password) < 6:
            flash('Password must be at least 6 characters', 'danger')
            return redirect('/register')

        # -----------------------------
        # HASH PASSWORD
        # -----------------------------
        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

        try:
            conn = get_db_connection()

            # SQL Injection Protection
            conn.execute(
                'INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
                (username, email, hashed_password)
            )

            conn.commit()
            conn.close()

            flash('Registration Successful! Please Login.', 'success')

            return redirect('/login')

        except sqlite3.IntegrityError:

            flash('Username or Email already exists', 'danger')

            return redirect('/register')

    return render_template('register.html')

# -----------------------------
# LOGIN ROUTE
# -----------------------------
@app.route('/login', methods=['GET', 'POST'])
def login():

    if request.method == 'POST':

        username = request.form['username'].strip()
        password = request.form['password']

        conn = get_db_connection()

        user = conn.execute(
            'SELECT * FROM users WHERE username = ?',
            (username,)
        ).fetchone()

        conn.close()

        # -----------------------------
        # CHECK PASSWORD
        # -----------------------------
        if user and bcrypt.check_password_hash(user['password'], password):

            session['user_id'] = user['id']
            session['username'] = user['username']

            flash('Login Successful!', 'success')

            return redirect('/dashboard')

        else:

            flash('Invalid Username or Password', 'danger')

            return redirect('/login')

    return render_template('login.html')

# -----------------------------
# DASHBOARD ROUTE
# -----------------------------
@app.route('/dashboard')
def dashboard():

    if 'user_id' not in session:

        flash('Please login first', 'danger')

        return redirect('/login')

    return render_template(
        'dashboard.html',
        username=session['username']
    )

# -----------------------------
# LOGOUT ROUTE
# -----------------------------
@app.route('/logout')
def logout():

    session.clear()

    flash('Logged out successfully', 'success')

    return redirect('/login')

# -----------------------------
# RUN APPLICATION
# -----------------------------
if __name__ == '__main__':
    app.run(debug=True)