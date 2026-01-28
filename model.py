import pandas as pd
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.pipeline import Pipeline

# 1. Load the new balanced data
df = pd.read_csv("cyber_data.csv")

# 2. Build a more sensitive Pipeline
# ngram_range=(1,2) allows the model to see "denial of service" as one concept
model_pipeline = Pipeline([
    ('tfidf', TfidfVectorizer(stop_words='english', ngram_range=(1,2))),
    ('clf', LinearSVC(class_weight='balanced'))
])

# 3. Train
model_pipeline.fit(df['text'], df['category'])

# 4. Save
joblib.dump(model_pipeline, 'threat_classifier_model.pkl')
print("Model re-trained and saved successfully!")