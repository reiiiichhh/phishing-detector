import secrets
from flask import Flask, make_response, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix
from main import analyze_url
from stats import init_db, save_scan, save_visitor, get_stats

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1)  # correct https detection on hosting
init_db()


def valid_id(value):
    return bool(value) and len(value) == 32 and all(c in "0123456789abcdef" for c in value)


@app.route("/", methods=["GET", "POST"])
def home():
    result = None
    url = ""
    error = None

    if request.method == "POST":
        url = request.form.get("url", "").strip()
        if not url:
            error = "Please enter a URL."
        else:
            result = analyze_url(url)
            save_scan(result)

    # anonymous visitor ID: a random number stored in a cookie
    visitor_id = request.cookies.get("vid")
    is_new = not valid_id(visitor_id)
    if is_new:
        visitor_id = secrets.token_hex(16)
    save_visitor(visitor_id)

    response = make_response(render_template("index.html", result=result, url=url, error=error))
    if is_new:
        response.set_cookie(
            "vid", visitor_id, max_age=60 * 60 * 24 * 365,
            httponly=True, samesite="Lax", secure=request.is_secure,
        )
    return response


@app.route("/stats")
def stats():
    return render_template("stats.html", s=get_stats())


if __name__ == "__main__":
    app.run(debug=True)
