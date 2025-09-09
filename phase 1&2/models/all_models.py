import joblib
import matplotlib.pyplot as plt
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, ConfusionMatrixDisplay

# Load train/test data
print(" Loading preprocessed data...")
X_train = joblib.load("X_train.pkl")
X_test = joblib.load("X_test.pkl")
y_train = joblib.load("y_train.pkl")
y_test = joblib.load("y_test.pkl")
print(" Data loaded successfully!")

# Decision Tree 
print("\n Decision Tree Classifier")
dt_model = DecisionTreeClassifier()
dt_model.fit(X_train, y_train)
dt_preds = dt_model.predict(X_test)

print(classification_report(y_test, dt_preds))
ConfusionMatrixDisplay.from_predictions(y_test, dt_preds)
plt.title("Decision Tree Confusion Matrix")
plt.show()

# Random Forest 
print("\n Random Forest Classifier")
rf_model = RandomForestClassifier(n_estimators=100, random_state=42)
rf_model.fit(X_train, y_train)
rf_preds = rf_model.predict(X_test)

print(classification_report(y_test, rf_preds))
ConfusionMatrixDisplay.from_predictions(y_test, rf_preds)
plt.title("Random Forest Confusion Matrix")
plt.show()

# Logistic Regression 
print("\n Logistic Regression")
lr_model = LogisticRegression(max_iter=1000)
lr_model.fit(X_train, y_train)
lr_preds = lr_model.predict(X_test)

print(classification_report(y_test, lr_preds))
ConfusionMatrixDisplay.from_predictions(y_test, lr_preds)
plt.title("Logistic Regression Confusion Matrix")
plt.show()

print("\n All models trained and evaluated successfully!")
