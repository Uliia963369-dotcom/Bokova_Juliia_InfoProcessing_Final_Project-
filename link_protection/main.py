import re
import ipaddress
from urllib.parse import urlparse

SUSPICIOUS_WORDS = [
    "login",
    "verify",
    "account",
    "password",
    "payment",
    "secure",
    "confirm",
    "bank",
     "wallet",
     "update",
     "bonus",
     "free",
     "urgent",
     "срочно",
     "подтвердить",
     "пароль",
     "оплата",
     "банк",
     "аккаунт"
]

def check_url(url):
    """Проверяет ссылку на распрастрваненные признаки риска"""
    
    findings = []
    score = 0
    
    url = url.strip()
    
    
    if not url:
        return {
            "score": 0,
            "level": "Ошибка",
            "findings": ["Ссылка не введена"]
        }
     
    if any(char.isspace() for char in url):
           return {
                     "score": 0,
                     "level": "Ошибка",
                     "findings": ["В ссылке присутствуют проблемы"]
                     
                 }    
              
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url = "https://" + url
        
    try: 
        parsed = urlparse(url)
        hostname = parsed.hostname
        
        if parsed.scheme not in ("http", "https") or not hostname:
            raise ValueError
        
    except ValueError: 
        return {
            "score": 0,
            "level": "Ошибка",
            "findings": ["Не удалось распознать интернет-адрес"]
            
        }      
      
    hostname = hostname.lower()
       
    if parsed.scheme != "https":
        score +=2
        findings.append(
            "Используется HTTP вместо HTTPS"
        )            
        
    
    
    try:
        ipaddress.ip_address(hostname)
        score += 3
        findings.append(
            "В адресе используется IP-адрес вместо доменного имени"
        )    
    except ValueError:
        pass
    
    if "@" in url:
        score += 3
        findings.append(
            "В ссылке присутствует символ "@", который может скрывать настоящий адрес"
        )
        
    if len(url) > 100:
     score += 1
     findings.append(
          "Ссылка имеет большую длину"
        )
            
    if "xn--" in hostname:
        score += 2
        findings.append(
            "В домене обнаружены символы Punycode"
        )       
        
    if hostname.count(".") >= 4:
        score += 1
        findings.append(
            "В адресной строке слишком много уровней поддоменов"
        )
        
    found_words = [
        word for word in SUSPICIOUS_WORDS
        if word in url.lower()
    ]    
    
    if found_words:
        score += min(len(found_words), 3)
        findings.append(
            "Обнаружены подозрительные слова:"
            + ",".join(found_words)
        )
        
    if score == 0:
        level = "Низкий"
    elif score <= 3:
        level = "Средний"
    else:
        level = "Высокий"
        
    if not findings:
        findings.append(
            "Явных подозрительных признаков не обнаружено"
        )                
        
    return {
        "score": score,
        "level": level,
        "findings": findings 
    }    
    
def main():
    print("=" * 55)
    print("ЗАЩИТА ССЫЛОК")
    print("Программа для выявления признаков интернет-мошейничества")    
    print("=" * 55)
    
    url = input("\nВведите интернет-ссылку:")
    
    result = check_url(url)
    
    print("\nРЕЗУЛЬТАТ ПРОВЕРКИ")
    print("-" * 55)
    
    if result["level"] == "Ошибка":
        print(result["findings"][0])
        return
    print(f"Уровень риска:{result['level']}")
    print(f"Колличество баллов:{result['score']}")
    
    print("\nОбнаруженные признаки:")
    
    for finding in result["findings"]:
        print(f"- {finding}")
        
    print("\nРекомендация:")
    print(
        "Не вводите пароли и банковские данные на подозрительных сайтах"
        "Проверяйте адрес отправителя и домен сайта"
    )    
     
    print(
        "\nВажно: программа выполняет предварительный анализ"
        " и не гарантирует безапасность ссылки"
    ) 
    
if __name__ == "__main__":
    main()    