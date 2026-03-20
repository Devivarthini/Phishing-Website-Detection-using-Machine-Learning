import pandas as pd
import joblib
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import confusion_matrix, accuracy_score

# ---------- Load Features ----------
X = pd.read_csv(
    r"D:\DEVI\PROJECT\PG Project - Phishing_detection_Project\ml\data\X_features.csv"
)

# ---------- Load Labels ----------
y = pd.read_csv(
    r"D:\DEVI\PROJECT\PG Project - Phishing_detection_Project\ml\data\y_labels.csv"
)

# If y_labels has a column name like "label", select it:
if len(y.columns) == 1:
    y = y.iloc[:, 0]

# ---------- Load Model ----------
model = joblib.load(
    r"D:\DEVI\PROJECT\PG Project - Phishing_detection_Project\ml\model\phishing_model.joblib"
)

# ---------- Predict ----------
y_pred = model.predict(X)

# ---------- Accuracy ----------
accuracy = accuracy_score(y, y_pred)
print("Model Accuracy:", round(accuracy * 100, 2), "%")

# ---------- Confusion Matrix ----------
cm = confusion_matrix(y, y_pred)

plt.figure(figsize=(6, 5))
sns.heatmap(
    cm,
    annot=True,
    fmt="d",
    cmap="Blues",
    xticklabels=["Legit", "Phishing"],
    yticklabels=["Legit", "Phishing"]
)
plt.xlabel("Predicted")
plt.ylabel("Actual")
plt.title("Confusion Matrix")

plt.savefig(
    r"D:\DEVI\PROJECT\PG Project - Phishing_detection_Project\ml\confusion_matrix.png"
)
plt.close()

print("Confusion matrix image saved successfully.")