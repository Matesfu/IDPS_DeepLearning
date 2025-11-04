import pandas as pd

# Load dataset
df = pd.read_csv(r'D:\5th year project\dataset\UNSW_NB15 datasets\UNSW_NB15_training-set.csv')  

# Choose the categorical column (e.g., 'proto' for protocol)
column_name = "proto"  

# List unique categories
unique_categories = df[column_name].unique()

print(f"Unique categories in '{column_name}' column:")
print(unique_categories)

column2_name= "service"
category= df[column2_name].unique()
print(f"Unique categories in '{column2_name}' column:")
print(category)