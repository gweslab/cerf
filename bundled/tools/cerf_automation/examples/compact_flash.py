import argparse
import json
import os

from cerf_automation import Cerf

parser = argparse.ArgumentParser(prog="python -m cerf_automation.examples.compact_flash")
parser.add_argument("endpoint")
parser.add_argument("socket", help="object path of a socket that accepts the cf type, ids joined by /")
parser.add_argument("image", help="output image file")
parser.add_argument("files", nargs="+")
parser.add_argument("--file-system", choices=["fat16", "fat32"], default="fat32")
parser.add_argument("--size-mb", type=int)
args = parser.parse_args()

image = os.path.abspath(args.image)
params = {"path": image, "file_system": args.file_system, "sources": [os.path.abspath(f) for f in args.files]}
if args.size_mb is not None:
    params["size_mb"] = args.size_mb

cerf = Cerf.connect(endpoint=args.endpoint, wait=10)
cerf.subscribe("object")
built = cerf.call("disk_image.create", **params)
print("built:", json.dumps(built))
if built["result"] == "done":
    cerf.socket.insert(path=args.socket.split("/"), type="cf", command="insert_image", argument=image)
    event = cerf.wait_event("object", lambda e: e["event"] in ("inserted", "failed"), timeout=60)
    print(event["event"], json.dumps(event["object"]["state"]["inserted"] if event["event"] == "inserted" else event))
cerf.close()
