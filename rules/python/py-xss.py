import html
import os
import subprocess

from django.http import HttpResponse
from django.shortcuts import render
from django.utils.safestring import mark_safe
from flask import Flask, Markup, jsonify, make_response, render_template, render_template_string, request, send_file
from markupsafe import escape

app = Flask(__name__)


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    # ruleid: py-xss
    return f"<h1>Hello {name}</h1>"


@app.route("/search", methods=["POST"])
def search():
    q = request.form.get("q")
    body = "<p>Results for " + q + "</p>"
    # ruleid: py-xss
    return body, 200


@app.route("/greet")
def greet():
    name = request.args["name"]
    # ruleid: py-xss
    return render_template_string("<p>Hi " + name + "</p>")


@app.route("/bio")
def bio():
    bio = request.form["bio"]
    # ruleid: py-xss
    return render_template("profile.html", bio=Markup(bio))


@app.route("/resp")
def resp():
    msg = request.args.get("msg")
    # ruleid: py-xss
    return make_response(f"<div>{msg}</div>")


def django_view(request):
    name = request.GET.get("name")
    # ruleid: py-xss
    return HttpResponse("<b>" + name + "</b>")


def django_safe(request):
    comment = request.POST["comment"]
    # ruleid: py-xss
    return render(request, "c.html", {"c": mark_safe(comment)})


@app.route("/hello-safe")
def hello_safe():
    name = request.args.get("name", "")
    # ok: py-xss
    return f"<h1>Hello {escape(name)}</h1>"


@app.route("/search-safe")
def search_safe():
    q = html.escape(request.args.get("q", ""))
    # ok: py-xss
    return "<p>Results for " + q + "</p>"


@app.route("/tpl")
def tpl():
    name = request.args.get("name")
    # ok: py-xss
    return render_template("hello.html", name=name)


@app.route("/api")
def api():
    name = request.args.get("name")
    # ok: py-xss
    return jsonify(name=name)


@app.route("/api-dict")
def api_dict():
    name = request.args.get("name")
    # ok: py-xss
    return {"name": name}


@app.route("/header")
def header():
    ref = request.headers.get("Referer")
    resp = make_response(("Saved.", {"X-From": ref}))
    # ok: py-xss
    return resp


@app.route("/where")
def where():
    # ok: py-xss
    return f"You are at {request.path}"


@app.route("/page/<int:n>")
def page(n):
    count = int(request.args.get("count", "10"))
    # ok: py-xss
    return f"<p>{count} items</p>"


def django_escaped(request):
    name = request.GET.get("name")
    # ok: py-xss
    return HttpResponse("<b>" + html.escape(name) + "</b>")


@app.route("/ping")
def ping():
    host = request.args.get("host")
    # ok: py-xss
    return subprocess.check_output(["ping", "-c", "1", host])


@app.route("/download")
def download():
    name = request.args.get("file")
    # ok: py-xss
    return send_file(os.path.join("/srv/exports", name))


@app.route("/api/users")
def api_users():
    page = request.args.get("page", 1)
    # ok: py-xss
    return User.to_collection_dict(User.query, page, 10, "api.get_users")


@app.route("/fmt")
def fmt():
    name = request.args.get("name")
    # ruleid: py-xss
    return "<p>Hello {}</p>".format(name)


@app.route("/joined")
def joined():
    tags = request.args.getlist("tag")
    # ruleid: py-xss
    return "<li>".join(tags)

@app.route("/names")
def names():
    q = request.args.get("q")
    # ok: py-xss
    return {"names": [str(n) for n in lookup(q)]}

@app.route("/names-list")
def names_list():
    q = request.args.get("q")
    # ok: py-xss
    return [str(n) for n in lookup(q)], 200


from starlette.responses import RedirectResponse
import urllib.parse


@app.get("/login")
def login_redirect():
    target = request.args.get("next")
    login_uri = f"/login/huggingface?{urllib.parse.urlencode({'_target_url': target})}"
    response = RedirectResponse(login_uri)
    # ok: py-xss
    return response


@app.get("/hello-raw")
def hello_raw():
    name = request.args.get("name")
    page = f"<h1>Hello {name}</h1>"
    # ruleid: py-xss
    return page


def export_csv(request):
    csv_data = request.GET.get("rows")
    # ok: py-xss
    return HttpResponse(csv_data, content_type="application/csv")


def export_html(request):
    body = request.GET.get("rows")
    # ruleid: py-xss
    return HttpResponse(body, content_type="text/html; charset=utf-8")


@app.route("/oauth2/")
def oauth2_done():
    tab_id = request.args.get("tab_id")
    # ok: py-xss
    return make_response(render_template("oauth2.html", tab_id=tab_id), 200)


@app.post("/gateway/chat")
async def gateway_chat():
    body = request.args.get("body")
    # ok: py-xss
    return await call_provider(body)


@app.route("/greet-async")
async def greet_async():
    name = request.args.get("name")
    # ruleid: py-xss
    return "<p>Hello " + name + "</p>"


# Django Ninja / FastAPI: a route that declares its response schema returns JSON (Wagtail API v3).
@router.get("/pages", response=list[PageSchema])
def list_pages(request):
    queryset = Page.objects.filter(title=request.GET.get("title"))
    # ok: py-xss
    return queryset


@app.get("/page", response_class=HTMLResponse)
def page(request):
    name = request.query_params.get("name")
    # ruleid: py-xss
    return "<h1>" + name + "</h1>"


from django.template import loader
from django.http import HttpResponse


def preview(request):
    # ok: py-xss
    return HttpResponse(loader.render_to_string("p.html", {"url": request.GET.get("u")}))


def listing(request):
    template = loader.get_template("list.html")
    # ok: py-xss
    return HttpResponse(template.render({"q": request.GET.get("q")}))


def raw(request):
    # ruleid: py-xss
    return HttpResponse("<h1>" + request.GET.get("q") + "</h1>")
