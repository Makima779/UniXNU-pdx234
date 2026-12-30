"""Stand-in for the 27027 control port: answers GESTURE, BTN, PWR and BL and records them. Local tests only."""
import socketserver, threading
class Mock(socketserver.ThreadingTCPServer):
    daemon_threads=True; allow_reuse_address=True
    def __init__(self):self.seen=[]; self.busy=0; super().__init__(('127.0.0.1',0),Handler); threading.Thread(target=self.serve_forever,daemon=True).start()
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        cmd=self.rfile.readline().decode().strip(); verb=cmd.split()[0]
        if verb=='GESTURE_STATUS':reply='GESTURE active=0 last=0'
        elif verb=='GESTURE' and self.server.busy:self.server.busy-=1; reply='ERR GESTURE rc=-2'
        elif verb in ('GESTURE','BTN','PWR','BL'):self.server.seen.append(cmd); reply={'GESTURE':'OK GESTURE queued','BTN':'OK BTN sent=1','PWR':'OK PWR sent=1','BL':'OK BL rc=0 level'}[verb]
        else:reply='ERR'
        self.wfile.write((reply+'\n').encode())
