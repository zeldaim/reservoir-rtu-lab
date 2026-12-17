from flask import Flask, request, jsonify
from pymongo import MongoClient
import datetime
import json
import paho.mqtt.publish as publish

app = Flask(__name__)

MONGO_URI = "mongodb://mongo:27017"
MQTT_HOST = "mqtt"
MQTT_PORT = 1883

mongo_client = MongoClient(MONGO_URI)
db = mongo_client.smartgrid


@app.route("/publish", methods=["POST"])
def publish_msg():
    try:
        data = request.json or {}
        data["timestamp"] = datetime.datetime.utcnow().isoformat()

        # 1) MongoDB 저장
        result = db.logs.insert_one(data)

        # PyMongo가 data에 _id를 꽂아놨으니 JSON으로 내리기 전에 문자열로 변환
        if "_id" in data:
            data["_id"] = str(data["_id"])   # <- 또는 del data["_id"]

        # 2) MQTT 전송 (실패해도 계속)
        mqtt_status = "ok"
        mqtt_detail = None
        try:
            publish.single(
                "grid/data",
                json.dumps(data),
                hostname=MQTT_HOST,
                port=MQTT_PORT,
                keepalive=5,
            )
        except Exception as e:
            mqtt_status = "failed"
            mqtt_detail = str(e)

        resp = {
            "status": "ok",
            "saved_to_mongo": True,
            "inserted_id": str(result.inserted_id),
            "data": data,
            "mqtt": mqtt_status,
        }
        if mqtt_detail:
            resp["mqtt_detail"] = mqtt_detail

        return jsonify(resp), 200

    except Exception as e:
        return jsonify({
            "status": "error",
            "error": str(e)
        }), 200


@app.route("/logs", methods=["GET"])
def get_logs():
    docs = []
    for d in db.logs.find().sort("timestamp", -1).limit(50):
        d["_id"] = str(d["_id"])
        docs.append(d)
    return jsonify(docs)


# ✅ 서버를 계속 실행시키는 부분 (안 꺼지는 줄)
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)

