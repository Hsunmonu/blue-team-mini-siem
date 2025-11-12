#!/usr/bin/env python3
import csv, os, random, string
from datetime import datetime, timedelta

random.seed(42)
os.makedirs('data', exist_ok=True)
base = datetime(2025, 1, 1, 12, 0, 0)

# conn.csv: ts,src,dst,dport,proto
with open('data/conn.csv','w',newline='') as f:
    w=csv.writer(f); w.writerow(['ts','src','dst','dport','proto'])
    # benign web
    for i in range(100):
        t = base + timedelta(seconds=i*5)
        w.writerow([t.isoformat(),'192.168.1.10','192.168.1.100',80,'tcp'])
    # scan from .50 touching many ports quickly
    for i,port in enumerate([21,22,23,25,53,80,110,139,143,443,445,3306,3389,5900,8080,8443,53,88,135,389,636,993,995]):
        t = base + timedelta(seconds=10 + i*2)
        w.writerow([t.isoformat(),'192.168.1.50','192.168.1.100',port,'tcp'])

# dns.csv: ts,src,qname,qtype
def rand_label(n): return ''.join(random.choice(string.ascii_lowercase) for _ in range(n))
with open('data/dns.csv','w',newline='') as f:
    w=csv.writer(f); w.writerow(['ts','src','qname','qtype'])
    # benign
    for i,host in enumerate(['www.example.com','api.example.com','cdn.example.net']*10):
        t = base + timedelta(seconds=i*7)
        w.writerow([t.isoformat(),'192.168.1.10',host,'A'])
    # suspicious burst from .60
    for i in range(40):
        sub = rand_label(24 + (i % 6))
        t = base + timedelta(seconds=30 + i*3)
        w.writerow([t.isoformat(),'192.168.1.60',f'{sub}.exfil.attacker.tld','A'])

# http.csv: ts,src,host,uri,status,user_agent
with open('data/http.csv','w',newline='') as f:
    w=csv.writer(f); w.writerow(['ts','src','host','uri','status','user_agent'])
    # benign browsing
    for i in range(30):
        t = base + timedelta(seconds=i*9)
        w.writerow([t.isoformat(),'192.168.1.20','intranet.local','/home',200,'Mozilla/5.0'])
    # repeated auth failures from .70
    for i in range(7):
        t = base + timedelta(seconds=15 + i*20)
        w.writerow([t.isoformat(),'192.168.1.70','intranet.local','/login',401,'curl/7.88'])
    for i in range(3):
        t = base + timedelta(seconds=15 + 7*20 + i*20)
        w.writerow([t.isoformat(),'192.168.1.70','intranet.local','/login',403,'curl/7.88'])

print('Wrote data/conn.csv, data/dns.csv, data/http.csv')
