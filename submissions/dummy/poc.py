import sys
# harmless intake test: prints a request it would send, sends nothing
print("GET /status?x=1 HTTP/1.1 to", sys.argv[1] if len(sys.argv) > 1 else "target")
