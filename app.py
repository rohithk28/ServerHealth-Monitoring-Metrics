from flask import Flask, render_template, request, redirect, url_for, flash, session
from werkzeug.utils import secure_filename
import numpy as np
import joblib
import os
import sqlite3

# Initialize Flask app
app = Flask(__name__)
app.secret_key = "supersecretkey"


scaler_bin = joblib.load('models/scaler_bin.pkl')
scaler_multi = joblib.load('models/scaler.pkl')
model_bin = joblib.load('models/model_binary.sav')
model_multi = joblib.load('models/model_multi.sav')

# =========================
# Feature List
# =========================
features = [
    'Src Port', 'Dst Port', 'Flow Duration', 'Flow Pkts/s', 'Flow IAT Mean',
    'Flow IAT Max', 'Bwd IAT Tot', 'Bwd IAT Mean', 'Bwd IAT Max',
    'Fwd Header Len', 'Bwd Header Len', 'Fwd Pkts/s', 'Bwd Pkts/s'
]


binary_classes = {0: 'Normal', 1: 'Attack'}
multi_classes = {
    1: 'TCP-SYN',
    2: 'TCP-SYN-ACK',
    3: 'TCP-ACK',
    4: 'TCP-RST',
    0: 'Normal'
}

DB_PATH = "users.db"

def init_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            email TEXT,
            mobile TEXT,
            password TEXT
        )
    """)
    conn.commit()
    conn.close()

init_db()

@app.route('/')
def home():
    return render_template('home.html')

@app.route('/logon', methods=['GET', 'POST'])
def logon():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        mobile = request.form['mobile']
        password = request.form['password']
        confirm = request.form['confirm']

        if password != confirm:
            flash("Passwords do not match!", "danger")
            return redirect(url_for('signup'))

        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username=?", (username,))
        existing_user = cursor.fetchone()
        if existing_user:
            flash("Username already exists!", "danger")
            conn.close()
            return redirect(url_for('signup'))

        cursor.execute("INSERT INTO users (username,email,mobile,password) VALUES (?,?,?,?)",
                       (username,email,mobile,password))
        conn.commit()
        conn.close()
        flash("Signup successful! Please login.", "success")
        return redirect(url_for('signin'))
    return render_template('signup.html')

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username=? AND password=?", (username,password))
    user = cursor.fetchone()
    conn.close()
    if user:
        session['user'] = username
        return redirect(url_for('index'))
    else:
        flash("Invalid credentials", "danger")
        return redirect(url_for('signin'))


@app.route('/signin')
def signin():
    return render_template('signin.html')

@app.route('/signup')
def signup():
    return render_template('signup.html')

@app.route('/logout')
def logout():
    session.pop('user', None)
    flash("Logged out successfully!", "info")
    return redirect(url_for('signin'))

@app.route('/index')
def index():

    return render_template('index.html', features=features)

@app.route('/predict', methods=['POST'])
def predict():
    try:
        # Get input values
        input_values = [float(request.form[feat]) for feat in features]
        input_array = np.array(input_values).reshape(1, -1)

        # Stage 1: Binary prediction
        X_bin = scaler_bin.transform(input_array)
        bin_pred = model_bin.predict(X_bin)[0]
        bin_label = binary_classes[bin_pred]

        # Stage 2: If Attack -> predict subtype
        if bin_label == 'Attack':
            X_multi = scaler_multi.transform(input_array)
            multi_pred = model_multi.predict(X_multi)[0]
            multi_label = multi_classes[multi_pred]
            result = f"🚨 Attack Detected: {multi_label}"
            color = "danger"
        else:
            result = "✅ Normal Traffic"
            color = "success"

        return render_template('result.html', result=result, color=color)

    except Exception as e:
        return render_template('result.html', result=f"Error: {str(e)}", color="warning")


if __name__ == '__main__':
    app.run()
