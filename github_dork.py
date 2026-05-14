import json, logging, os, re, time
import requests

logger = logging.getLogger(__name__)

DORK_TEMPLATES = [
    '/(?:[a-zA-Z0-9-]+\\.)+{domain_esc}/',
    '/https?:\\/\\/(?:[a-zA-Z0-9-]+\\.)*{domain_esc}\\/[^\\s"\'<>\\)]+/',
    '/https?:\\/\\/(?:[a-zA-Z0-9-]+\\.)*{domain_esc}\\/api\\b[^\\s"\'<>\\)]*/  ',
    '/https?:\\/\\/(?:[a-zA-Z0-9-]+\\.)*{domain_esc}\\/admin\\b[^\\s"\'<>\\)]*/  ',
    '/https?:\\/\\/(?:[a-zA-Z0-9-]+\\.)*{domain_esc}\\/v[0-9]+\\b[^\\s"\'<>\\)]*/  ',
    '"{domain}" password',       '"{domain}" secret',
    '"{domain}" api_key',        '"{domain}" token',
    '"{domain}" authorization',  '"{domain}" private_key',
    '"{domain}" access_key',     '"{domain}" client_secret',
    '"{domain}" filename:.env',
    '"{domain}" filename:config.yml',
    '"{domain}" filename:docker-compose.yml',
    '"{domain}" filename:application.properties',
    '"{domain}" filename:.htpasswd',
    '"{domain}" filename:*.pem',
    '"{domain}" filename:settings.py',
    '"{domain}" filename:web.config',
    '"{domain}" s3.amazonaws.com',
    '"{domain}" storage.googleapis.com',
    '"{domain}" blob.core.windows.net',
    '"{domain}" DB_PASSWORD',
    '"{domain}" SMTP_PASSWORD',
    '"{domain}" AWS_SECRET',
    '"{domain}" jdbc:',
    '"{domain}" mongodb+srv://',
    '"{domain}" "staging" OR "dev" OR "internal" OR "uat"',
]

STATIC_JUNK_EXT = {'.css','.png','.jpg','.jpeg','.gif','.svg','.ico',
                   '.woff','.woff2','.ttf','.eot','.webp','.bmp','.map'}
URL_PAT = re.compile(r'https?://[^\s"\'<>]+')
API     = 'https://api.github.com/search/code'

def _headers():
    token = os.environ.get('GITHUB_TOKEN','').strip()
    h = {'Accept':'application/vnd.github.v3.text-match+json',
         'User-Agent':'github-dorker/1.0'}
    if token: h['Authorization'] = f'Bearer {token}'
    return h

def generate_dorks(domain):
    esc = domain.replace('.','\\.')
    return [t.format(domain=domain,domain_esc=esc).strip() for t in DORK_TEMPLATES]

def query(dork, headers):
    try:
        r = requests.get(API, headers=headers, params={'q':dork,'per_page':30}, timeout=20)
        if r.status_code in (403,429):
            wait = max(int(r.headers.get('X-RateLimit-Reset', time.time()+60))-int(time.time()),10)+2
            time.sleep(wait)
            r = requests.get(API, headers=headers, params={'q':dork,'per_page':30}, timeout=20)
        if r.status_code == 422: return {}
        r.raise_for_status()
        return r.json()
    except: return {}

def extract(data, domain):
    findings, urls = [], set()
    for item in data.get('items',[]):
        matches = []
        for tm in item.get('text_matches',[]):
            frag = tm.get('fragment','')
            matches.append(frag)
            for url in URL_PAT.findall(frag):
                url = url.rstrip('.,;:)!?"\'')
                if domain in url and os.path.splitext(url.split('?')[0].lower())[1] not in STATIC_JUNK_EXT:
                    urls.add(url)
        findings.append({'repo':item.get('repository',{}).get('full_name',''),
                         'file':item.get('path',''),
                         'url':item.get('html_url',''),
                         'matches':matches})
    return findings, urls

def run(domain, output_dir='./output', rate_limit=8.0):
    os.makedirs(output_dir, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(message)s', datefmt='%H:%M:%S')
    headers = _headers()
    dorks   = generate_dorks(domain)
    all_urls, all_findings = set(), []

    for i,dork in enumerate(dorks,1):
        logger.info('[%d/%d] %s', i, len(dorks), dork[:80])
        data = query(dork, headers)
        if data.get('total_count',0) == 0: time.sleep(rate_limit); continue
        findings, urls = extract(data, domain)
        new = urls - all_urls
        all_urls.update(urls); all_findings.extend(findings)
        logger.info('  %d results | %d new URLs | total %d', data['total_count'], len(new), len(all_urls))
        time.sleep(rate_limit)

    open(f'{output_dir}/github_urls.txt','w').write('\n'.join(sorted(all_urls)))
    json.dump(all_findings, open(f'{output_dir}/github_findings.json','w'), indent=2)
    logger.info('Done: %d URLs, %d findings → %s', len(all_urls), len(all_findings), output_dir)
    return all_urls, all_findings

if __name__ == '__main__':
    import sys
    domain = sys.argv[1] if len(sys.argv)>1 else input('Target domain: ')
    run(domain)
