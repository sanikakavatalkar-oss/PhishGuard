
from flask import Flask, render_template, request, jsonify
from werkzeug.exceptions import BadRequest

from scanner import analyze_url
from database import (
    initialize_database,
    save_scan,
    get_scan_history,
    get_statistics
)

app = Flask(__name__)

# Application configuration
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

# Initialize SQLite database
initialize_database()


# Home route
@app.route("/")
def home():
    return render_template("index.html")


# URL scanning API
@app.route("/api/scan", methods=["POST"])
def scan_url():

    # Check whether request contains JSON
    if not request.is_json:
        return jsonify({
            "success": False,
            "error": "Request must contain JSON data."
        }), 415

    try:
        data = request.get_json()

    except BadRequest:
        return jsonify({
            "success": False,
            "error": "Invalid JSON format."
        }), 400

    # Validate JSON structure
    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "error": "JSON data must be an object."
        }), 400

    url = data.get("url", "")

    try:
        # Analyze submitted URL
        result = analyze_url(url)

        # Store scan result
        save_scan(result)

        return jsonify({
            "success": True,
            "result": result
        }), 200

    except ValueError as error:
        return jsonify({
            "success": False,
            "error": str(error)
        }), 400

    except Exception:
        app.logger.exception("Unexpected scanning error")

        return jsonify({
            "success": False,
            "error": "An internal error occurred."
        }), 500


# Scan history API
@app.route("/api/history", methods=["GET"])
def history():

    try:
        records = get_scan_history()

        return jsonify({
            "success": True,
            "history": records
        }), 200

    except Exception:
        app.logger.exception("History retrieval failed")

        return jsonify({
            "success": False,
            "error": "Unable to retrieve scan history."
        }), 500


# Dashboard statistics API
@app.route("/api/stats", methods=["GET"])
def stats():

    try:
        statistics = get_statistics()

        return jsonify({
            "success": True,
            "statistics": statistics
        }), 200

    except Exception:
        app.logger.exception("Statistics retrieval failed")

        return jsonify({
            "success": False,
            "error": "Unable to retrieve statistics."
        }), 500


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
