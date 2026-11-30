import os

from flask import Flask

app = Flask(__name__)

if __name__ == "__main__":
    # ruleid: py-flask-debug-exposed
    app.run(host="0.0.0.0", port=5010, debug=True)

if __name__ == "__main__":
    # ruleid: py-flask-debug-exposed
    app.run(debug=True, host="0.0.0.0", port=5009)

if __name__ == "__main__":
    # ok: py-flask-debug-exposed
    app.run(debug=True)

if __name__ == "__main__":
    # ok: py-flask-debug-exposed
    app.run(host="0.0.0.0", port=8000, debug=os.environ.get("FLASK_DEBUG") == "1")

if __name__ == "__main__":
    # ok: py-flask-debug-exposed
    app.run(host="0.0.0.0", port=8000)


def serve_misconfigured():
    other = Flask("other")
    other.debug = True
    # ruleid: py-flask-debug-exposed
    other.run(host="0.0.0.0")
