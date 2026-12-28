# -*- coding: utf-8 -*-
"""
Created on Thu Jul 18 12:42:45 2024

@author: Vivek
"""

import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

from pathlib import Path
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder
from sklearn.pipeline import make_pipeline

# Read the original samples without overwriting the training data.
data = pd.read_csv(Path(__file__).with_name("network_traffic_data.csv"))
X = data.drop(columns="label")
y = data["label"]
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, random_state=42, stratify=y
)
preprocess = ColumnTransformer([
    ("values", StandardScaler(), ["duration", "src_bytes", "dst_bytes"]),
    ("categories", OneHotEncoder(handle_unknown="ignore"), ["protocol_type", "service", "flag"]),
])
model = make_pipeline(preprocess, RandomForestClassifier(n_estimators=100, random_state=42))
model.fit(X_train, y_train)


def detect_intrusion(packet_data):
    return model.predict(packet_data)


print(detect_intrusion(X_test.head(1)))

# Snort Integration (to be added to Snort configuration file)
snort_rule = """
alert tcp any any -> any any (msg:"Potential Intrusion Detected"; sid:1000001; content:"|00 11 22 33|"; threshold:type threshold, track by_src, count 1, seconds 60; resp:rst_all; pcre:"/\\x00\\x11\\x22\\x33/"; flow:established,to_server; metadata:service http; reference:url,example.com;)
"""

print(snort_rule)
