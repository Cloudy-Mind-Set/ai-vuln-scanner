import sqlite3

# Hardcoded fake AWS key (Gitleaks test)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"

def get_user(username):
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # SQL Injection vulnerability (Semgrep test)
    query = f"SELECT * FROM users WHERE name = '{username}'"
    return cursor.execute(query).fetchall()

def run_code(user_input):
    # Dangerous eval usage (Semgrep test)
    return eval(user_input)
STRIPE_API_KEY = os.getenv("STRIPE_API_KEY")
