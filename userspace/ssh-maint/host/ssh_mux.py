"""Local TCP bridge. A new SSH connection always performs fresh device discovery."""
import argparse, asyncio, contextlib, plistlib, struct, sys
H = struct.Struct("<IIII")

async def request(host_port, payload, tag):
    reader, writer = await asyncio.open_connection("127.0.0.1", host_port)
    try:
        body = plistlib.dumps(dict(ClientVersionString="pdx-ssh/1", ProgName="pdx-ssh",
                                    kLibUSBMuxVersion=3, **payload))
        writer.write(H.pack(len(body)+16, 1, 8, tag)+body)
        await writer.drain()
        size, v, kind, reply = H.unpack(await reader.readexactly(16))
        if not 16 < size <= 2**20 or (v, kind, reply) != (1, 8, tag):
            raise ValueError("invalid mux header")
        msg = plistlib.loads(await reader.readexactly(size-16))
        if not isinstance(msg, dict):
            raise ValueError("invalid mux payload")
        return reader, writer, msg
    except BaseException:
        writer.close()
        raise

async def connect(mux_port, device_id):
    _, w, reply = await request(mux_port, dict(MessageType="ListDevices"), 1)
    w.close()
    ids = [d["DeviceID"] for d in reply.get("DeviceList", [])
           if d.get("Properties", {}).get("ConnectionType") == "USB"
           and (device_id is None or device_id == d["DeviceID"])]
    if len(ids) != 1:
        raise OSError("need one USB device")
    r, w, res = await request(mux_port, dict(MessageType="Connect", DeviceID=ids[0],
                                           PortNumber=0xae08), 2) # htons(2222)
    if res.get("Number") != 0 or res.get("MessageType") != "Result":
        w.close()
        raise OSError("connect refused")
    return r, w

async def copy_stream(r, w):
    while True:
        data = await r.read(65536)
        if not data:
            if w.can_write_eof():
                w.write_eof()
            return
        w.write(data)
        await w.drain()

async def bridge(r, w, mux_port, device_id=None):
    peer = None
    jobs = []
    try:
        for attempt in range(4):
            if r.at_eof():
                return
            try:
                rr, peer = await asyncio.wait_for(connect(mux_port, device_id), 4)
                break
            except (OSError, EOFError, asyncio.TimeoutError):
                if attempt == 3:
                    return
                await asyncio.sleep(.2 * (2**attempt))
        jobs = [asyncio.create_task(copy_stream(r, peer)), asyncio.create_task(copy_stream(rr, w))]
        done, pending = await asyncio.wait(jobs, return_when=asyncio.FIRST_COMPLETED)
        for job in done:
            job.result()
        if pending:
            await asyncio.wait_for(asyncio.gather(*pending), 10)
    except (ValueError, KeyError, TypeError, OSError, EOFError, asyncio.TimeoutError, plistlib.InvalidFileException):
        pass
    finally:
        for job in jobs:
            job.cancel()
        for writer in (w, peer):
            if writer:
                writer.close()
        await asyncio.gather(*jobs, return_exceptions=True)

async def serve(a):
    server = await asyncio.start_server(lambda r,w: bridge(r,w,a.mux_port,a.device_id),
                                        "127.0.0.1", a.port)
    async with server:
        print("SSH loopback port", server.sockets[0].getsockname()[1], flush=True)
        await server.serve_forever()

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--mux-port", type=int, default=27015)
    p.add_argument("--port", type=int, default=2222)
    p.add_argument("--device-id", type=int)
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(serve(p.parse_args()))
