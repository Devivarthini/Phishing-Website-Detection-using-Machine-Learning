import mysql.connector
from passlib.context import CryptContext

pwd_context = CryptContext(schemes=["bcrypt_sha256"], deprecated="auto")

def get_connection():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="tfft",  # your MySQL password
        database="phishing_db",
        port=3306
    )

# ------------------- USER FUNCTIONS -------------------

def create_user(name, email, password):
    conn = get_connection()
    cursor = conn.cursor()

    hashed_password = pwd_context.hash(password)

    try:
        cursor.execute(
            "INSERT INTO users (name, email, password) VALUES (%s, %s, %s)",
            (name, email, hashed_password)
        )
        conn.commit()
        return True
    except mysql.connector.Error as e:
        print("INSERT ERROR:", e)
        return False
    finally:
        conn.close()


def authenticate_user(email, password):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT id, name, password FROM users WHERE email = %s",
        (email,)
    )

    user = cursor.fetchone()
    conn.close()

    if user and pwd_context.verify(password, user[2]):
        return user

    return None

# ------------------- HISTORY FUNCTIONS -------------------

def save_record(user_id, url, prediction, risk_score, reasons):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "INSERT INTO history (user_id, url, prediction, risk_score, reasons) VALUES (%s, %s, %s, %s, %s)",
        (user_id, url, prediction, risk_score, reasons)
    )

    conn.commit()
    conn.close()


def get_history(user_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT url, prediction, risk_score, created_at, reasons FROM history WHERE user_id = %s ORDER BY id DESC",
        (user_id,)
    )

    rows = cursor.fetchall()
    conn.close()
    return rows

def clear_user_history(user_id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "DELETE FROM history WHERE user_id = %s",
        (user_id,)
    )

    conn.commit()
    conn.close()