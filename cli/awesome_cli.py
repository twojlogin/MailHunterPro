"""MailHunterPro - CLI Tool"""
import argparse
import os
import sys
import json

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from core.config import MailHunterConfig
from core.database import MailHunterDB
from core.parser import EmailParser
from core.security_analyzer import SecurityAnalyzer
from core.header_analyzer import HeaderAnalyzer
from core.url_reputation import URLReputation
from core.ioc_extractor import IOCExtractor
from core.brand_detector import BrandDetector
from core.report_generator import ReportGenerator
from core.batch_analyzer import BatchAnalyzer
from core.email_client import EmailClient

def main():
    parser = argparse.ArgumentParser(
        description='MailHunterPro — Advanced Email Security Analyzer',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s analyze suspicious.eml
  %(prog)s batch ./emails/ --format html
  %(prog)s analyze suspicious.eml --vt-key YOUR_KEY
  %(prog)s batch ./emails/ --json-output results.json
        """
    )
    subparsers = parser.add_subparsers(dest='command', help='Command to run')

    analyze_parser = subparsers.add_parser('analyze', help='Analyze a single .eml file')
    analyze_parser.add_argument('file', help='Path to .eml file')
    analyze_parser.add_argument('--vt-key', help='VirusTotal API key')
    analyze_parser.add_argument('--output-dir', '-o', help='Output directory for reports')
    analyze_parser.add_argument('--format', choices=['json', 'html', 'both'], default='both', help='Report format')

    batch_parser = subparsers.add_parser('batch', help='Batch analyze all .eml files in a directory')
    batch_parser.add_argument('directory', help='Directory containing .eml files')
    batch_parser.add_argument('--vt-key', help='VirusTotal API key')
    batch_parser.add_argument('--output-dir', '-o', help='Output directory for reports')
    batch_parser.add_argument('--format', choices=['json', 'html', 'both'], default='both', help='Report format')
    batch_parser.add_argument('--json-output', help='Save summary to JSON file')

    scan_parser = subparsers.add_parser('scan-mailbox', help='Scan messages from configured IMAP account (read-only)')
    scan_parser.add_argument('--account', required=True, help='Configured account/provider name (e.g. gmail, gmail_praca)')
    scan_parser.add_argument('--folder', default='INBOX', help='IMAP folder (default: INBOX)')
    scan_parser.add_argument('--limit', type=int, default=20, help='Max messages to scan (default: 20)')
    scan_parser.add_argument('--vt-key', help='VirusTotal API key')

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return

    config = MailHunterConfig()
    db = MailHunterDB()
    eml_parser = EmailParser()
    security_analyzer = SecurityAnalyzer(config, db)
    header_analyzer = HeaderAnalyzer()
    ioc_extractor = IOCExtractor()
    brand_detector = BrandDetector()
    vt_key = args.vt_key or config.get_api_key('virustotal')
    url_reputation = URLReputation(vt_key=vt_key)
    output_dir = args.output_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'reports')
    report_generator = ReportGenerator(output_dir=output_dir)

    batch_analyzer = BatchAnalyzer(
        eml_parser, security_analyzer, header_analyzer,
        ioc_extractor, brand_detector, report_generator, url_reputation
    )

    if args.command == 'analyze':
        result = batch_analyzer.analyze_file(args.file)
        if not result:
            print(f"Failed to analyze {args.file}")
            sys.exit(1)

        print(f"\n{'='*60}")
        print(f"MailHunterPro Analysis Report")
        print(f"{'='*60}")
        print(f"File: {args.file}")
        print(f"Score: {result['score']}/100")
        print(f"Verdict: {result['verdict']}")
        print(f"Flags: {', '.join(result['flags']) if result['flags'] else 'None'}")

        if result['header_findings']:
            print(f"\nAuthentication Findings:")
            for f in result['header_findings']:
                print(f"  [{f['weight']:+d}] {f['type']}: {f['detail']}")

        if result['brand_findings']:
            print(f"\nBrand Impersonation:")
            for f in result['brand_findings']:
                print(f"  [{f['weight']:+d}] {f['brand']}: {f['detail']}")

        iocs = result.get('iocs', {})
        if iocs.get('defanged'):
            print(f"\nExtracted IOCs:")
            for ioc in iocs['defanged']:
                print(f"  {ioc['type']}: {ioc['defanged']}")

        print(f"\nReports:")
        print(f"  JSON: {result['report_json']}")
        print(f"  HTML: {result['report_html']}")
        print(f"{'='*60}\n")

    elif args.command == 'batch':
        if not os.path.isdir(args.directory):
            print(f"Directory not found: {args.directory}")
            sys.exit(1)

        print(f"Scanning directory: {args.directory}")
        results = batch_analyzer.analyze_directory(args.directory)
        summary = batch_analyzer.generate_summary(results)

        print(f"\n{'='*60}")
        print(f"Batch Analysis Summary")
        print(f"{'='*60}")
        print(f"Total files: {summary['total']}")
        print(f"Malicious: {summary['malicious']} ({summary['malicious_pct']}%)")
        print(f"Suspicious: {summary['suspicious']}")
        print(f"Clean: {summary['clean']}")
        print(f"Average score: {summary['average_score']}")
        print(f"Highest score: {summary['highest_score']}")

        if summary['top_flags']:
            print(f"\nTop Flags:")
            for item in summary['top_flags']:
                print(f"  {item['flag']}: {item['count']}x")

        print(f"\nIndividual Results:")
        for r in results:
            flag_str = ', '.join(r['flags'][:3]) if r['flags'] else 'None'
            print(f"  [{r['score']:3d}] {r['verdict']:8s} | {os.path.basename(r['file']):40s} | {flag_str}")

        if args.json_output:
            with open(args.json_output, 'w') as f:
                json.dump({'summary': summary, 'results': [
                    {'file': os.path.basename(r['file']), 'score': r['score'], 'verdict': r['verdict'], 'flags': r['flags']}
                    for r in results
                ]}, f, indent=2, default=str)
            print(f"\nSummary saved to: {args.json_output}")

        print(f"{'='*60}\n")

    elif args.command == 'scan-mailbox':
        vt_key = args.vt_key or config.get_api_key('virustotal')
        url_reputation.vt_key = vt_key or url_reputation.vt_key
        client = EmailClient(config)
        account = args.account
        folder = args.folder
        limit = max(1, min(int(args.limit or 20), 200))

        print(f"Connecting to account: {account} / folder: {folder}")
        if not client.connect(account):
            print("Failed to connect/login. Check account config and app password.")
            sys.exit(1)
        try:
            total = client.select_folder(folder)
            ids = client.search_messages('ALL')
            if not ids:
                print("No messages found.")
                return
            selected = ids[-limit:]
            print(f"Messages in folder: {total}. Scanning last {len(selected)} message(s)...")
            scanned = 0
            suspicious = 0
            for msg_num in selected:
                msg = client.fetch_message(msg_num)
                if not msg:
                    continue
                parsed = eml_parser.parse_message(msg)
                if not parsed:
                    continue
                analyzed = security_analyzer.analyze_email(parsed)
                header_result = header_analyzer.analyze(analyzed.get('headers', {}))
                brand_result = brand_detector.analyze(analyzed)
                iocs = ioc_extractor.extract_all(analyzed)

                url_results = {}
                for link in analyzed.get('links', []) or []:
                    url = link.get('url', '') if isinstance(link, dict) else ''
                    if not url:
                        continue
                    try:
                        u_score, u_findings = url_reputation.analyze_url(url)
                    except Exception:
                        u_score, u_findings = 0, []
                    url_results[url] = {'score': int(u_score or 0), 'findings': u_findings or []}

                analysis = analyzed.setdefault('analysis', {})
                combined = int(analysis.get('suspicious_score', 0) or 0)
                combined += int(header_result[0] or 0) if isinstance(header_result, (tuple, list)) else 0
                combined += int(brand_result[0] or 0) if isinstance(brand_result, (tuple, list)) else 0
                for u in url_results.values():
                    combined += int(u.get('score', 0) or 0)
                analysis['suspicious_score'] = min(combined, 100)

                db.insert_email(analyzed, account, folder)
                scanned += 1
                if analysis['suspicious_score'] >= 50:
                    suspicious += 1
                print(f"  [{analysis['suspicious_score']:3d}] {analyzed.get('headers',{}).get('From','')[:35]:35} | {str(analyzed.get('headers',{}).get('Subject',''))[:60]}")
            print(f"\nDone. Scanned: {scanned}, suspicious(>=50): {suspicious}. Saved to DB.")
        finally:
            client.disconnect()

if __name__ == '__main__':
    main()
