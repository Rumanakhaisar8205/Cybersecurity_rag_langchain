import nest_asyncio
nest_asyncio.apply()
import json
import pandas as pd
from datasets import Dataset
from ragas import evaluate
from langchain_openai import ChatOpenAI
from ragas.metrics import (
    faithfulness,
    answer_relevancy,
    context_precision,
    context_recall
)

from query import ask_for_evaluation

# =========================
# LOAD DATASET
# =========================

with open(
    r"D:\Gen_cyber\Gen_cyber\clean_dataset.json",
    "r",
    encoding="utf-8"
) as f:

    test_data = json.load(f)

results = []

# =========================
# RUN EVALUATION
# =========================

for item in test_data[:3]:

    question = item["question"]
    ground_truth = item["ground_truth"]

    print(f"\nQuestion: {question}")

    response = ask_for_evaluation(question)

    answer = response["answer"]
    contexts = response["contexts"]

    results.append({
        "question": question,
        "answer": answer,
        "contexts": contexts,
        "ground_truth": ground_truth
    })

# =========================
# CREATE DATASET
# =========================

dataset = Dataset.from_pandas(
    pd.DataFrame(results)
)

# =========================
# RUN RAGAS
# =========================

score = evaluate(
    dataset,
    metrics=[
        faithfulness,
        answer_relevancy,
        context_precision,
        context_recall
    ],
    llm=ChatOpenAI(
        model="gpt-3.5-turbo",
        temperature=0
    ),
    raise_exceptions=False
)

# =========================
# PRINT RESULTS
# =========================

print("\n===== FINAL SCORES =====")
print(score)

# =========================
# SAVE CSV
# =========================

score_df = score.to_pandas()

score_df.to_csv(
    "evaluation_results.csv",
    index=False
)

print("\nSaved to evaluation_results.csv")