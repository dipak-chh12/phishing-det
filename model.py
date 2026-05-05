import pandas as pd
from utils import extract_features
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
from xgboost import XGBClassifier
import pickle

df = pd.read_csv("dataset_phishing(1).csv")

df['status'] = df['status'].map({
    'legitimate': 0,
    'phishing': 1
})

X_data = []
y_data = []

for i in range(len(df)):
    feats = extract_features(df.loc[i, "url"])
    if feats is not None:
        X_data.append(feats)
        y_data.append(df.loc[i, "status"])

X = pd.DataFrame(X_data)
y = pd.Series(y_data)

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

model = XGBClassifier(
    n_estimators=200,
    max_depth=6,
    learning_rate=0.1,
    use_label_encoder=False,
    eval_metric='logloss'
)

model.fit(X_train, y_train)

y_pred = model.predict(X_test)
print("Accuracy:", accuracy_score(y_test, y_pred))

with open("model.pkl", "wb") as f:
    pickle.dump(model, f)

with open("features.pkl", "wb") as f:
    pickle.dump(X.columns.tolist(), f)