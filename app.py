from flask import Flask, request, render_template
from imapclient import IMAPClient
import email

from transformers import pipeline

app = Flask(__name__)

# --- Load AI Pipelines (do this once for speed) ---
classifier = pipeline('zero-shot-classification', model='facebook/bart-large-mnli')
generator = pipeline('text-generation', model='gpt2')

def is_suspicious_advanced(subject, body):
    text = (subject or '') + ' ' + (body or '')
    candidate_labels = ['phishing', 'urgent', 'personal', 'work', 'spam', 'finance']
    result = classifier(text, candidate_labels)
    labels_scores = dict(zip(result['labels'], result['scores']))
    suspicious = labels_scores.get('phishing', 0) > 0.5 or labels_scores.get('spam', 0) > 0.5
    return suspicious

def draft_reply(subject, body):
    prompt = f"You received this email:\nSubject: {subject}\nBody: {body}\n\nDraft a polite reply."
    results = generator(prompt, max_length=60, do_sample=True)
    return results[0]['generated_text']

def get_email_tag(subject, body):
    candidate_labels = ['Work', 'Personal', 'Finance', 'Promotions']
    result = classifier((subject or '') + ' ' + (body or ''), candidate_labels)
    tag = result['labels'][0] if result['labels'] else 'General'
    return tag

def fetch_emails(imap_server, user, password, max_emails=10):
    emails = []
    try:
        with IMAPClient(imap_server) as client:
            client.login(user, password)
            client.select_folder('INBOX')
            messages = client.search(['NOT', 'DELETED'])
            messages = messages[-max_emails:]
            response = client.fetch(messages, ['ENVELOPE', 'RFC822'])
            for uid, data in response.items():
                envelope = data[b'ENVELOPE']
                subject = envelope.subject.decode() if envelope.subject else ''
                from_ = envelope.from_[0].mailbox.decode() + '@' + envelope.from_[0].host.decode()
                msg = email.message_from_bytes(data[b'RFC822'])
                body = ''
                if msg.is_multipart():
                    for part in msg.walk():
                        if part.get_content_type() == 'text/plain':
                            body = part.get_payload(decode=True).decode(errors='ignore')
                            break
                else:
                    body = msg.get_payload(decode=True).decode(errors='ignore')
                suspicious = is_suspicious_advanced(subject, body)
                reply_draft = draft_reply(subject, body)
                tag = get_email_tag(subject, body)
                emails.append({'subject': subject, 'from_': from_, 'suspicious': suspicious, 'draft_reply': reply_draft, 'tag': tag})
        # Sort emails by suspicious first, then tag
        emails.sort(key=lambda x: (not x['suspicious'], x['tag']))
    except Exception as e:
        return None, str(e)
    return emails, None

@app.route('/', methods=['GET', 'POST'])
def index():
    emails = None
    error = None
    if request.method == 'POST':
        email_addr = request.form['email']
        password = request.form['password']
        imap_server = request.form['imap_server']
        emails, error = fetch_emails(imap_server, email_addr, password)
        if emails is None:
            emails = []
    return render_template('index.html', emails=emails, error=error)

if __name__ == "__main__":
    app.run(debug=True)
