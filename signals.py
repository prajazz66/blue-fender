"""Run locally alongside the app. Only supply trusted alerts and approved file paths."""
import argparse
import hashlib
import ipaddress
import os
import time
from pathlib import Path
from memory import Memory
from campaigns import Campaigns


def source(memory, value):
    return hashlib.blake2s(value.encode(),key=memory.key,digest_size=12).hexdigest()


def fingerprint(path):
    try:
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError:
        return "unreadable"


def inspect(memory, path, actor, enroll=False):
    key = "file."+source(memory,str(path.absolute()))
    current = fingerprint(path)
    if enroll:
        if current=="unreadable":
            raise ValueError("Cannot enroll an unreadable file")
        memory.set(key,current)
        memory.set(key+".last",current)
        return False
    expected = memory.setting(key)
    if not expected:
        raise ValueError("Enroll the verified file first")
    if current!=memory.setting(key+".last"):
        if current!=expected:
            memory.signal(actor,"file_integrity")
        else:
            memory.signal(actor,"file_restored")
        memory.set(key+".last",current)
    return current!=expected


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command",choices=["enroll","watch","privilege_change","endpoint_alert"])
    parser.add_argument("--file",type=Path)
    parser.add_argument("--client",type=ipaddress.ip_address)
    args = parser.parse_args()
    memory = Memory(os.getenv("BF_STATE",".bluefender"))
    if args.command in ("privilege_change","endpoint_alert"):
        if not args.client:
            parser.error("Supply the verified client address for this event")
        index=Campaigns.configured()
        actor=source(index or memory,str(args.client))
        memory.signal(actor,args.command)
        if index:
            index.record(actor,int(time.time()))
        return
    if not args.file or args.client:
        parser.error("File monitoring requires --file only")
    actor = source(memory,"asset:"+str(args.file.absolute()))
    if args.command=="enroll":
        inspect(memory,args.file,actor,True)
        return
    while True:
        inspect(memory,args.file,actor)
        time.sleep(15)


if __name__=="__main__":
    main()
