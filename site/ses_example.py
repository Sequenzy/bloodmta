from ses_bridge import client

ses = client()

response = ses.send_email(
    FromEmailAddress="demo@example.org",
    Destination={"ToAddresses": ["reader@example.net"]},
    Content={"Simple": {
        "Subject": {"Data": "Hello"},
        "Body": {"Text": {"Data": "Sent through BloodMTA."}},
    }},
)
print(response["MessageId"], response["ResponseMetadata"]["RequestId"])
