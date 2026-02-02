from flask import Flask, request, jsonify
from flask_pymongo import PyMongo
from flask_bcrypt import Bcrypt
from flask_cors import CORS

app = Flask(__name__)

# ✅ CORS (React on 3000)
CORS(app, resources={r"/*": {"origins": "http://localhost:3000"}})

# ✅ MongoDB
app.config["MONGO_URI"] = "mongodb://localhost:27017/authdb"
mongo = PyMongo(app)
bcrypt = Bcrypt(app)


@app.route("/")
def home():
    return "Backend Connected 🚀"


# ---------- REGISTER ----------
@app.route("/register", methods=["POST"])
def register():
    try:
        data = request.json
        name = data.get("name")
        email = data.get("email")
        password = data.get("password")

        if not name or not email or not password:
            return jsonify({"msg": "All fields required"}), 400

        users = mongo.db.users

        if users.find_one({"email": email}):
            return jsonify({"msg": "User already exists"}), 400

        hashed = bcrypt.generate_password_hash(password).decode("utf-8")

        users.insert_one({
            "name": name,
            "email": email,
            "password": hashed
        })

        return jsonify({"msg": "Registration successful"}), 201

    except Exception as e:
        print("REGISTER ERROR:", e)
        return jsonify({"msg": "Backend error"}), 500


# ---------- LOGIN ----------
@app.route("/login", methods=["POST"])
def login():
    try:
        data = request.json
        email = data.get("email")
        password = data.get("password")

        users = mongo.db.users
        user = users.find_one({"email": email})

        if not user:
            return jsonify({"msg": "Invalid credentials"}), 401

        if not bcrypt.check_password_hash(user["password"], password):
            return jsonify({"msg": "Invalid credentials"}), 401

        return jsonify({"msg": "Login successful"}), 200

    except Exception as e:
        print("LOGIN ERROR:", e)
        return jsonify({"msg": "Backend error"}), 500


# ---------- READ ----------
@app.route("/users", methods=["GET"])
def get_users():
    data = list(mongo.db.users.find({}, {"password": 0}))
    return jsonify(data)


# ---------- UPDATE ----------
@app.route("/update/<email>", methods=["PUT"])
def update_user(email):
    data = request.json
    mongo.db.users.update_one(
        {"email": email},
        {"$set": {"name": data.get("name")}}
    )
    return jsonify({"msg": "User updated"})


# ---------- DELETE ----------
@app.route("/delete/<email>", methods=["DELETE"])
def delete_user(email):
    mongo.db.users.delete_one({"email": email})
    return jsonify({"msg": "User deleted"})


# ---------- RUN ----------
if __name__ == "__main__":
    print("Starting Flask server...")
    app.run(host="127.0.0.1", port=5000, debug=True, use_reloader=False)

