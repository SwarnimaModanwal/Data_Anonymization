from flask import Blueprint, request, jsonify
from config import mongo, bcrypt
from flask_jwt_extended import create_access_token
from datetime import timedelta

auth_routes = Blueprint("auth", __name__)

@auth_routes.route("/register", methods=["POST"])
def register():
    users = mongo.db.users
    data = request.json

    if users.find_one({"email": data["email"]}):
        return jsonify({"msg": "User already exists"}), 400

    hashed_password = bcrypt.generate_password_hash(
        data["password"]
    ).decode("utf-8")

    user = {
        "name": data["name"],
        "email": data["email"],
        "password": hashed_password
    }

    users.insert_one(user)

    return jsonify({"msg": "Registration Successful ✅"}), 201


@auth_routes.route("/login", methods=["POST"])
def login():
    users = mongo.db.users
    data = request.json

    user = users.find_one({"email": data["email"]})

    if not user:
        return jsonify({"msg": "User not found ❌"}), 401

    if not bcrypt.check_password_hash(user["password"], data["password"]):
        return jsonify({"msg": "Wrong password ❌"}), 401

    token = create_access_token(identity=str(user["_id"]),
                                expires_delta=timedelta(days=1))

    return jsonify({"msg": "Login Successful ✅", "token": token})
