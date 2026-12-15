from openai import OpenAI
import json

# 测试DeepSeek API
API_KEY = "sk-cb398852acba405389cd8e298fb73a67"

try:
    print("测试调用DeepSeek API...")
    client = OpenAI(api_key=API_KEY, base_url="https://api.deepseek.com")
    
    response = client.chat.completions.create(
        model="deepseek-chat",
        messages=[
            {"role": "user", "content": "请生成一个简单的Hello World程序，使用Java语言"}
        ],
        temperature=0.2,
    )
    
    print("✅ API调用成功!")
    print("响应内容:")
    print(response.choices[0].message.content)
except Exception as e:
    print(f"❌ API调用失败: {e}")
