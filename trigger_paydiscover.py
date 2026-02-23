#!/usr/bin/env python3
"""
Trigger /paydiscover command via Telegram Bot API.
Sends a message as a command to the bot by using sendMessage to the owner chat,
then the bot's pipeline will pick it up.

This uses the Telegram Bot API's getUpdates + sendMessage to simulate
the /paydiscover command being sent by the owner.
"""
import os, sys, json, requests, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config_v3 import DorkerConfig

config = DorkerConfig()
TOKEN = config.telegram_bot_token
CHAT_ID = config.telegram_chat_id  # Owner's chat
GROUP_ID = getattr(config, 'telegram_group_id', '') or CHAT_ID

API = f"https://api.telegram.org/bot{TOKEN}"

# The /paydiscover command format:
# /paydiscover [methods] [gateways]
# methods: dorks,ct,tech,verify,backlinks,directories  (or "all")
# gateways: stripe,paypal,adyen,braintree,shopify,square,klarna,mollie,...
CMD = "/paydiscover all stripe,paypal,adyen,braintree,shopify,square,klarna,mollie,authorize.net"

print(f"Sending command to bot: {CMD}")
print(f"Chat ID: {GROUP_ID}")

# Send the command text as a message
r = requests.post(f"{API}/sendMessage", json={
    "chat_id": int(GROUP_ID),
    "text": CMD,
})

if r.ok:
    result = r.json()
    if result.get("ok"):
        print(f"✅ Message sent. The bot should pick this up via polling.")
        print(f"   Message ID: {result['result']['message_id']}")
        print(f"\n⚠️  NOTE: The bot only processes commands from USER messages.")
        print(f"   Bot-sent messages are NOT processed as commands.")
        print(f"   You need to send this command from your Telegram app:")
        print(f"\n   {CMD}")
    else:
        print(f"❌ API error: {result}")
else:
    print(f"❌ HTTP error: {r.status_code} {r.text}")
