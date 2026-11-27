import socket
import sys

ports = [int(x) for x in sys.argv[1:]] or [51423, 35381, 35382]
for port in ports:
    s = socket.socket()
    s.settimeout(6)
    try:
        s.connect(("bore.pub", port))
        print("bore.pub", port, "CONNECTED")
        try:
            s.settimeout(2)
            print("   banner:", repr(s.recv(200)))
        except Exception:
            print("   no banner")
    except Exception as e:
        print("bore.pub", port, "FAIL", e)
    finally:
        s.close()
