
from flask import Flask, render_template, request, jsonify
from scanner import analyze_url
from database import (
    initialize_database,
    save_scan,
    get_scan_history,
    get_statistics
)

app = Flask(__name__)

# Initialize SQLite database
initialize_database()


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/scan", methods=["POST"])
def scan_url():

    data = request.get_json(silent=True) or {}
    url = data.get("url", "")

    try:
        result = analyze_url(url)

        # Save result to database
        save_scan(result)

        return jsonify({
            "success": True,
            "result": result
        })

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


@app.route("/api/history", methods=["GET"])
def history():

    records = get_scan_history()

    return jsonify({
        "success": True,
        "history": records
    })


@app.route("/api/stats", methods=["GET"])
def stats():

    statistics = get_statistics()

    return jsonify({
        "success": True,
        "statistics": statistics
    })


if __name__ == "__main__":
    app.run(debug=True, port=5000)
