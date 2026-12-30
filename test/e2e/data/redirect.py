import json
import threading

from werkzeug.serving import make_server
from werkzeug.wrappers import Request, Response

received: list[tuple[str, int, bool]] = []
destination_status = 404


@Request.application
def app(request: Request) -> Response:
    global destination_status
    if request.path == "/_requests" and not request.is_secure:
        if request.method == "PUT":
            destination_status = request.get_json()
            received.clear()
        return Response(json.dumps(received), mimetype="application/json")

    if request.path != "/login":
        return Response(status=404)

    if any(scheme == request.scheme for scheme, _, _ in received):
        response = Response(status=429)
    elif not request.is_secure:
        host = request.host.removesuffix(":8000")
        response = Response(status=301, headers={"Location": f"https://{host}/login"})
    elif destination_status == 401:
        response = Response(status=401, headers={"WWW-Authenticate": 'Basic realm="Restricted"'})
    else:
        response = Response(status=404)

    # Keep only the two expected hops and the first unexpected retry.
    if len(received) < 3:
        received.append((request.scheme, response.status_code, "Authorization" in request.headers))
    return response


if __name__ == "__main__":
    https = make_server("0.0.0.0", 443, app, ssl_context="adhoc")
    threading.Thread(target=https.serve_forever, daemon=True).start()
    make_server("0.0.0.0", 8000, app).serve_forever()
