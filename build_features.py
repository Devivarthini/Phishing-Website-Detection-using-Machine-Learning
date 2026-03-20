import pandas as pd
from urllib.parse import urlparse

# Load raw dataset
df = pd.read_csv(r"D:\DEVI\PROJECT\PG Project - Phishing_detection_Project\ml\data\urls.csv")

# Binary label: phishing = 1, others = 0
df['label'] = df['type'].apply(lambda x: 1 if x == 'phishing' else 0)

def extract_features(url):
    features = {}
    features['url_length'] = len(url)
    features['dot_count'] = url.count('.')
    features['has_at_symbol'] = 1 if '@' in url else 0

    domain = urlparse(url).netloc
    features['has_dash_in_domain'] = 1 if '-' in domain else 0
    features['has_https'] = 1 if url.startswith('https') else 0

    suspicious_words = ['login', 'verify', 'update', 'secure', 'bank', 'free']
    features['suspicious_word_count'] = sum(1 for word in suspicious_words if word in url.lower())

    features['has_ip'] = 1 if domain.replace('.', '').isdigit() else 0
    return features

# Sample for speed
sample_df = df.sample(20000, random_state=42)

X = pd.DataFrame([extract_features(u) for u in sample_df['url']])
y = sample_df['label'].reset_index(drop=True)

print("Features generated:", X.columns.tolist())

# Save
X.to_csv(r"D:\DEVI\PROJECT\PG Project - Phishing_detection_Project\ml\data\X_features.csv", index=False)
y.to_csv(r"D:\DEVI\PROJECT\PG Project - Phishing_detection_Project\ml\data\y_labels.csv", index=False)

print("Saved new X_features.csv and y_labels.csv")
