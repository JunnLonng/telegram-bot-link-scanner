import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse

import re
import os
def get_domains_from_url(base_url, href):
    """
    Helper to extract valid domains from a relative or absolute URL.
    Returns a list of domain strings.
    """
    if href.startswith(('javascript:', 'mailto:', 'tel:')):
        return []
        
    domain_pattern = r'(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b'
    found_domains = re.findall(domain_pattern, href)
    
    invalid_tlds = {'html', 'htm', 'php', 'aspx', 'jsp', 'js', 'css', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'xml', 'ashx'}
    
    valid_domains = []
    for d in found_domains:
        d = d.lower().rstrip('.')
        tld = d.split('.')[-1]
        if tld not in invalid_tlds:
            if d not in valid_domains:
                valid_domains.append(d)
                
    # Also include standard netloc just in case
    full_url = urljoin(base_url, href)
    parsed = urlparse(full_url)
    if parsed.netloc:
        netloc_domain = parsed.netloc.split(':')[0].lower().rstrip('.')
        if re.match(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$', netloc_domain):
            if netloc_domain not in valid_domains:
                valid_domains.append(netloc_domain)
            
    return valid_domains

def get_page_domains(url, failures=None):
    """
    Fetches a page and returns a set of unique domains found in <a> tags.
    If the page cannot be fetched, the URL is appended to `failures` (when given)
    so callers can tell a failed scrape apart from a page with no links.
    """
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
        response = requests.get(url, headers=headers, timeout=15)
        response.raise_for_status()
        
        soup = BeautifulSoup(response.text, 'html.parser')
        domains = set()
        
        for a_tag in soup.find_all('a', href=True):
            extracted_domains = get_domains_from_url(url, a_tag['href'])
            for domain in extracted_domains:
                domains.add(domain)
        return domains
    except Exception as e:
        print(f"Error scraping {url}: {e}")
        if failures is not None:
            failures.append(url)
        return set()

def update_whitelist_from_sgdi(failures=None):
    base_urls = [
        "https://www.sgdi.gov.sg/ministries",
        "https://www.sgdi.gov.sg/statutory-boards",
        "https://www.sgdi.gov.sg/organs-of-state"
    ]
    
    # Helper to get full URLs for navigation
    def get_full_urls(page_url):
        try:
            headers = {'User-Agent': 'Mozilla/5.0'}
            resp = requests.get(page_url, headers=headers, timeout=10)
            resp.raise_for_status()
            soup = BeautifulSoup(resp.text, 'html.parser')
            links = set()
            for a in soup.find_all('a', href=True):
                full = urljoin(page_url, a['href'])
                links.add(full)
            return links
        except Exception as e:
            print(f"Error crawling {page_url}: {e}")
            if failures is not None:
                failures.append(page_url)
            return set()

    all_target_pages = []
    
    for url in base_urls:
        print(f"Starting crawl at {url}...")
        links = get_full_urls(url)
        # We look for links that match the category being crawled
        section_id = url.split('/')[-1]
        section_pages = [link for link in links if f"/{section_id}/" in link]
        if not section_pages and failures is not None and url not in failures:
            # An index page that yields no entity pages means the layout changed
            # or the fetch returned something unexpected: treat it as a failure.
            failures.append(url)
        all_target_pages.extend(section_pages)
        
    unique_pages = list(set(all_target_pages))
    print(f"Found {len(unique_pages)} SGDI entity pages to scan.")
    
    all_whitelisted_domains = set()
    
    # Visit each entity page
    for i, page_url in enumerate(unique_pages):
        print(f"[{i+1}/{len(unique_pages)}] Scanning {page_url}...")
        domains_on_page = get_page_domains(page_url, failures)
        all_whitelisted_domains.update(domains_on_page)
        
    return list(all_whitelisted_domains)

def update_whitelist_from_gov_trusted(failures=None):
    url = "https://www.gov.sg/trusted-sites/"
    print(f"Starting crawl at {url}...")
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0'
        }
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, 'html.parser')
        
        domains = set()
        domain_pattern = r'(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b'
        
        # Look for explicit links
        for a_tag in soup.find_all('a', href=True):
            href = a_tag['href']
            if href.startswith('http') or href.startswith('www.'):
                parsed = urlparse(href if href.startswith('http') else 'https://' + href)
                if parsed.netloc:
                    netloc = parsed.netloc.split(':')[0].lower()
                    if netloc.startswith('www.'):
                        netloc = netloc[4:]
                    if netloc and '.' in netloc:
                        domains.add(netloc)
                        
        # Look for plain text mentions
        page_text = soup.get_text()
        found_in_text = re.findall(domain_pattern, page_text)
        invalid_tlds = {'html', 'htm', 'php', 'aspx', 'jsp', 'js', 'css', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'pdf'}
        
        for d in found_in_text:
            d = d.lower().rstrip('.')
            tld = d.split('.')[-1]
            if tld not in invalid_tlds and 'gov.sg' in d:
               if d.startswith('www.'):
                   d = d[4:]
               domains.add(d)

        print(f"Found {len(domains)} trusted sites.")
        if not domains and failures is not None:
            failures.append(url)
        return list(domains)
    except Exception as e:
        print(f"Error crawling {url}: {e}")
        if failures is not None:
            failures.append(url)
        return []

def update_whitelist_from_mas(failures=None):
    mas_url = "https://eservices.mas.gov.sg/fid/institution?count=0"
    print(f"Starting crawl at {mas_url}...")
    # Using filter_gov_sg=False because banks are commercial (e.g. dbs.com, uob.com)
    # But we might want to apply some other validation or trust purely what's on MAS site.
    # For now, let's grab all domains linked from the main listing.
    
    # Note: The MAS directory page might modify content via JS or pagination.
    # We will try a simple static scrape first.
    domains = get_page_domains(mas_url, failures)
    if not domains and failures is not None and mas_url not in failures:
        failures.append(mas_url)
    return list(domains)

WHITELIST_PATH = os.path.join(os.path.dirname(__file__), "local_whitelist_domains.txt")

# A clean scrape may still drop some domains (an agency is merged or renamed), but a
# result this much smaller than the current list points to a broken scrape instead.
MIN_SHRINK_RATIO = 0.8

def read_whitelist(path=WHITELIST_PATH):
    """Returns the domains currently saved in the whitelist file (empty set if missing)."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            return {line.strip().lower() for line in f if line.strip()}
    except FileNotFoundError:
        return set()

def write_whitelist(domains, path=WHITELIST_PATH):
    """Writes the whitelist atomically so the bot never reads a half-written file."""
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        for domain in sorted(domains):
            f.write(domain + "\n")
    os.replace(tmp_path, path)

def merge_whitelist(existing, scraped, scrape_failed):
    """
    Decides what the new whitelist should be.

    The scraped list replaces the existing one only when every source scraped
    cleanly and the result is not drastically smaller. Otherwise the scraped
    domains are added to the existing list, so a partial failure can only grow
    the whitelist, never shrink it.

    Returns (new_domains, replaced) where replaced is True if old entries were dropped.
    """
    if not scraped:
        return set(existing), False
    if scrape_failed:
        return set(existing) | set(scraped), False
    if existing and len(scraped) < len(existing) * MIN_SHRINK_RATIO:
        return set(existing) | set(scraped), False
    return set(scraped), True

def update_whitelist(path=WHITELIST_PATH):
    print("Starting automated whitelist update...")
    failures = []
    sgdi_domains = update_whitelist_from_sgdi(failures)
    gov_trusted_domains = update_whitelist_from_gov_trusted(failures)
    mas_domains = update_whitelist_from_mas(failures)
    
    GLOBAL_COMPANIES = [
        "google.com", "microsoft.com", "apple.com", "amazon.com", "facebook.com", "github.com"
    ]
    
    HIGH_PROFILE_BRANDS = [
        "dbs.com", "uob.com.sg", "ocbc.com", "google.com", "microsoft.com", 
        "apple.com", "amazon.com", "facebook.com", "instagram.com", "paypal.com"
    ]
    
    scraped = set(sgdi_domains + gov_trusted_domains + mas_domains)
    print(f"\nTotal unique domains scraped: {len(scraped)}")
    print(f"(SGDI: {len(sgdi_domains)}, Gov Trusted: {len(gov_trusted_domains)}, MAS: {len(mas_domains)})")
    if failures:
        print(f"{len(failures)} page(s) failed to scrape: {', '.join(failures[:5])}{' ...' if len(failures) > 5 else ''}")
    
    existing = read_whitelist(path)
    new_domains, replaced = merge_whitelist(existing, scraped, scrape_failed=bool(failures))
    new_domains |= set(GLOBAL_COMPANIES + HIGH_PROFILE_BRANDS)
    
    if replaced:
        print(f"All sources scraped cleanly. Replacing whitelist ({len(existing)} -> {len(new_domains)} domains).")
    else:
        print(f"Scrape incomplete or much smaller than before. Keeping existing entries and adding new ones ({len(existing)} -> {len(new_domains)} domains).")
    
    write_whitelist(new_domains, path)
    print(f"Domains successfully saved to {path}")
    return new_domains

def periodic_whitelist_update(engine):
    """Background task to periodically pull updates to the heuristic whitelist."""
    import time
    while True:
        try:
            update_whitelist()
        except Exception as e:
            print(f"Periodic whitelist update failed: {e}")
        time.sleep(86400) # Sleep for 24 hours

if __name__ == "__main__":
    update_whitelist()