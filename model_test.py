import tensorflow as tf
import numpy as np
import pandas as pd
from sklearn.preprocessing import MinMaxScaler, OneHotEncoder
import joblib  # To load saved scaler and encoder

model= tf.keras.models.load_model("./model/dnn_model.h5")
model.compile(optimizer="adam", loss="binary_crossentropy", metrics=["accuracy"])
print(model.summary())
def feature_labeling(feature):
    global model
    if model is None:
        print("Error: Model is not loaded")
        return None
    # Check if feature is empty
    if feature is None or (isinstance(feature, np.ndarray) and feature.size == 0):
        print("ERROR: No features available for prediction.")
        return None
    prediction= model.predict(feature)
    binary_prediction= (prediction>0.5).astype(int)
    print(f"............model pridiction is: {binary_prediction}")
    return binary_prediction


"""# Load the trained scaler and encoder (previously saved during training)
scaler = joblib.load("scaler.pkl")  # Load MinMaxScaler
encoder = joblib.load("encoder.pkl")  # Load OneHotEncoder"""

# Columns used during training
numerical_cols = ['dur', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate', 'sttl',
       'dttl', 'sload', 'dload', 'sloss', 'dloss', 'sinpkt', 'dinpkt', 'sjit',
       'djit', 'swin', 'stcpb', 'dtcpb', 'dwin', 'tcprtt', 'synack', 'ackdat',
       'smean', 'dmean', 'trans_depth', 'response_body_len', 'ct_srv_src',
       'ct_state_ttl', 'ct_dst_ltm', 'ct_src_dport_ltm', 'ct_dst_sport_ltm',
       'ct_dst_src_ltm', 'is_ftp_login', 'ct_ftp_cmd', 'ct_flw_http_mthd',
       'ct_src_ltm', 'ct_srv_dst', 'is_sm_ips_ports']  # Replace with actual numerical feature names
category_cols = ['proto', 'service', 'state']  # Replace with actual categorical feature names
# Load the trained scaler and encoder
scaler = joblib.load("./model/scaler.pkl")  # Load MinMaxScaler
encoder = joblib.load("./model/encoder.pkl")  # Load OneHotEncoder
def preprocess_features(feature_df):
    """Transform extracted features to match model input format"""
    try:
        # Ensure all expected columns exist in feature_df
        missing_numerical = [col for col in numerical_cols if col not in feature_df.columns]
        missing_categorical = [col for col in category_cols if col not in feature_df.columns]

        if missing_numerical:
            print(f"Warning: Missing numerical columns: {missing_numerical}")
        if missing_categorical:
            print(f"Warning: Missing categorical columns: {missing_categorical}")

        # Fill missing numerical columns with 0 (if any)
        for col in missing_numerical:
            feature_df[col] = 0.0

        # Fill missing categorical columns with empty string (if any)
        for col in missing_categorical:
            feature_df[col] = ""

        # Scale numerical features
        feature_df[numerical_cols] = scaler.transform(feature_df[numerical_cols])

        # Encode categorical features
        X_encoded = encoder.transform(feature_df[category_cols])
        X_encoded_df = pd.DataFrame(X_encoded, columns=encoder.get_feature_names_out(category_cols))

        # Concatenate numerical and categorical features
        X_final = pd.concat([feature_df[numerical_cols], X_encoded_df], axis=1)
        feature_final=np.array(X_final)
        print("....................the feature correctly mapped.................")
        return feature_final  # Convert to NumPy array
    except Exception as e:
        print(f"Error processing features: {e}")
        return None
