#!/usr/bin/env python3
import argparse, yaml, pandas as pd

def parse_ts(s): return pd.to_datetime(s, utc=True, errors='coerce')

def load_csvs(data_dir):
    conn = pd.read_csv(f'{data_dir}/conn.csv').assign(ts=lambda df: df['ts'].apply(parse_ts)).sort_values('ts')
    dns  = pd.read_csv(f'{data_dir}/dns.csv' ).assign(ts=lambda df: df['ts'].apply(parse_ts)).sort_values('ts')
    http = pd.read_csv(f'{data_dir}/http.csv').assign(ts=lambda df: df['ts'].apply(parse_ts)).sort_values('ts')
    return conn, dns, http

def rule_port_scan(conn, window_s, unique_ports):
    alerts = []
    if conn.empty: return alerts
    for src, sub in conn.groupby('src'):
        for _, row in sub.iterrows():
            t0 = row['ts'] - pd.Timedelta(seconds=window_s)
            window = sub[(sub['ts'] >= t0) & (sub['ts'] <= row['ts'])]
            uniq = window['dport'].nunique()
            if uniq >= unique_ports:
                alerts.append({'timestamp': row['ts'].isoformat(), 'src': src,
                               'indicator': 'PORT_SCAN', 'score': int(uniq),
                               'details': f'{uniq} unique dst ports in {window_s}s'})
                break
    return alerts

def rule_dns_tunnel(dns, window_s, min_queries, min_label_len):
    alerts = []
    if dns.empty: return alerts
    dns = dns.copy()
    dns['label_len'] = dns['qname'].astype(str).str.split('.').str[0].str.len().fillna(0).astype(int)
    for src, sub in dns.groupby('src'):
        for _, row in sub.iterrows():
            t0 = row['ts'] - pd.Timedelta(seconds=window_s)
            window = sub[(sub['ts'] >= t0) & (sub['ts'] <= row['ts']) & (sub['label_len'] >= min_label_len)]
            cnt = len(window)
            if cnt >= min_queries:
                alerts.append({'timestamp': row['ts'].isoformat(), 'src': src,
                               'indicator': 'DNS_TUNNEL_SUSPECT', 'score': int(cnt),
                               'details': f'{cnt} long-label DNS queries in {window_s}s'})
                break
    return alerts

def rule_http_bruteforce(http, window_s, fail_threshold):
    alerts = []
    if http.empty: return alerts
    sub = http.copy()
    sub['status'] = sub['status'].astype(int)
    sub = sub[sub['status'].isin([401,403])]
    for src, g in sub.groupby('src'):
        for _, row in g.iterrows():
            t0 = row['ts'] - pd.Timedelta(seconds=window_s)
            window = g[(g['ts'] >= t0) & (g['ts'] <= row['ts'])]
            cnt = len(window)
            if cnt >= fail_threshold:
                alerts.append({'timestamp': row['ts'].isoformat(), 'src': src,
                               'indicator': 'HTTP_BRUTEFORCE_SUSPECT', 'score': int(cnt),
                               'details': f'{cnt} auth failures in {window_s}s'})
                break
    return alerts

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--data_dir', default='data')
    ap.add_argument('--out', default='alerts.csv')
    ap.add_argument('--rules', default='rules.yml')
    args = ap.parse_args()

    with open(args.rules, 'r', encoding='utf-8') as f:
        cfg = yaml.safe_load(f)

    conn, dns, http = load_csvs(args.data_dir)
    alerts = []
    alerts += rule_port_scan(conn, cfg['scan_window_sec'], cfg['scan_unique_ports'])
    alerts += rule_dns_tunnel(dns, cfg['dns_window_sec'], cfg['dns_min_queries'], cfg['dns_min_label_len'])
    alerts += rule_http_bruteforce(http, cfg['http_window_sec'], cfg['http_fail_threshold'])

    df = pd.DataFrame(alerts, columns=['timestamp','src','indicator','score','details']).sort_values(['timestamp','indicator'])
    df.to_csv(args.out, index=False)
    print(f'Wrote {len(df)} alerts to {args.out}')

if __name__ == '__main__':
    main()
