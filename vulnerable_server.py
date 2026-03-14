from flask import Flask, request

app = Flask(__name__)

# Fake database
users = {
    "1": "Alice",
    "2": "Bob",
    "3": "Charlie"
}

@app.route("/test.php")
def vulnerable_endpoint():

    user_id = request.args.get("id", "")

    # Simulate SQL injection error behavior
    if "'" in user_id or "OR" in user_id.upper():
        return "SQL syntax error near ''", 500

    if user_id in users:
        return f"User: {users[user_id]}"

    return "User not found"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)