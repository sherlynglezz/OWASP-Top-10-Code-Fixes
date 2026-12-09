"""Sample 9. Fetch only application-owned destination choices."""
import argparse
from urllib.error import URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

DESTINATIONS = {"python-license": "https://docs.python.org/3/license.html"}
MAX_BYTES = 256 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def fetch_document(name):
    if name not in DESTINATIONS:
        raise ValueError("Choose a supported document.")
    # Ignore environment proxies and reject redirects to any different destination.
    opener = build_opener(ProxyHandler({}), NoRedirect())
    with opener.open(DESTINATIONS[name], timeout=5) as response:
        data = response.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise ValueError("Document exceeds the response size limit.")
        return data.decode("utf-8", errors="replace")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("document", choices=DESTINATIONS)
    args = parser.parse_args()
    try:
        print(fetch_document(args.document))
    except (URLError, OSError, ValueError):
        parser.exit(1, "The approved document could not be fetched.\n")


if __name__ == "__main__":
    main()
