"""Exercise an in-process HTTP request without opening a listener."""
import importlib
import sys


def respond():
    client = importlib.import_module("requests")
    return client.Request("GET", "https://example.invalid/").prepare().method


def flask_request():
    from flask import Flask

    app = Flask(__name__)
    app.add_url_rule("/", view_func=respond)
    assert app.test_client().get("/").data == b"GET"


def django_request():
    import django
    from django.conf import settings
    from django.http import HttpResponse
    from django.test import Client
    from django.urls import path

    settings.configure(ROOT_URLCONF=__name__, ALLOWED_HOSTS=["testserver"])
    django.setup()
    global urlpatterns
    urlpatterns = [path("", lambda request: HttpResponse(respond()))]
    assert Client().get("/").content == b"GET"


if __name__ == "__main__":
    {"flask": flask_request, "django": django_request}[sys.argv[1]]()
    if "--reference" in sys.argv:
        loaded = {vars(m).get("__file__") for m in list(sys.modules.values()) if m is not None}
        import json
        from pathlib import Path
        from importlib import metadata

        paths = {Path(p).resolve() for p in loaded if p}
        print(json.dumps(sorted(d.name.lower().replace("_", "-") for d in metadata.distributions()
                                if any(d.locate_file(f).resolve() in paths for f in d.files or ()))))
