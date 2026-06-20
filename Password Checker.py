import re
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
import csv

class PasswordStrengthChecker:
    MIN_LENGTH = 8
    RECOMMENDED_LENGTH = 12
    
    DICTIONARY_WORDS = [
        'password', 'login', 'admin', 'welcome', 'monkey', 'dragon',
        'master', 'qwerty', 'shadow', 'sunshine', 'princess', 'football',
        'baseball', 'soccer', 'hockey', 'batman', 'superman', 'love',
        'hello', 'charlie', 'donald', 'robert', 'john', 'michael'
    ]
    
    COMMON_PASSWORDS = [
        'password', 'password123', '123456', '123456789', 'qwerty',
        'admin', 'admin123', '12345678', '12345', '111111', '000000',
        'password1', 'abc123', 'monkey', '1234567', 'letmein', 'trustno1',
        'dragon', 'baseball', 'iloveyou', 'sunshine', 'master', 'welcome',
        'shadow', 'ashley', 'football', 'jesse', 'andrew', 'tigger'
    ]
    
    def __init__(self):
        self.results = {}
        self.score = 0
        self.rating = ""
    
    def check_password(self, password):
        self.results = {
            'password': password,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'length_check': False,
            'uppercase_check': False,
            'lowercase_check': False,
            'number_check': False,
            'symbol_check': False,
            'common_password_check': False,
            'repeated_chars_check': True,
            'dictionary_word_check': False,
            'issues': [],
            'recommendations': []
        }
        self.score = 0
        self._check_length(password)
        self._check_uppercase(password)
        self._check_lowercase(password)
        self._check_number(password)
        self._check_symbol(password)
        self._check_common_password(password)
        self._check_repeated_chars(password)
        self._check_dictionary_words(password)
        self._calculate_score()
        self._determine_rating()
        self.results['final_score'] = self.score
        self.results['rating'] = self.rating
        return self.results
    
    def _check_length(self, password):
        length = len(password)
        if length >= self.RECOMMENDED_LENGTH:
            self.results['length_check'] = True
            self.score += 30
        elif length >= self.MIN_LENGTH:
            self.results['length_check'] = True
            self.score += 20
            self.results['recommendations'].append(f"Increase to {self.RECOMMENDED_LENGTH}+ chars")
        else:
            self.results['length_check'] = False
            self.results['issues'].append(f"Password too short: {length} chars (need {self.MIN_LENGTH})")
            self.results['recommendations'].append(f"Use at least {self.MIN_LENGTH} characters")
    
    def _check_uppercase(self, password):
        if re.search(r'[A-Z]', password):
            self.results['uppercase_check'] = True
            self.score += 10
        else:
            self.results['uppercase_check'] = False
            self.results['issues'].append("No uppercase letters (A-Z)")
            self.results['recommendations'].append("Add uppercase letters")
    
    def _check_lowercase(self, password):
        if re.search(r'[a-z]', password):
            self.results['lowercase_check'] = True
            self.score += 10
        else:
            self.results['lowercase_check'] = False
            self.results['issues'].append("No lowercase letters (a-z)")
            self.results['recommendations'].append("Add lowercase letters")
    
    def _check_number(self, password):
        if re.search(r'[0-9]', password):
            self.results['number_check'] = True
            self.score += 10
        else:
            self.results['number_check'] = False
            self.results['issues'].append("No numbers (0-9)")
            self.results['recommendations'].append("Add numbers")
    
    def _check_symbol(self, password):
        if re.search(r'[!@#$%^&*()_+\-=\[\]{};:\'",.<>?\/\\|`~]', password):
            self.results['symbol_check'] = True
            self.score += 10
        else:
            self.results['symbol_check'] = False
            self.results['issues'].append("No symbols (!@#$)")
            self.results['recommendations'].append("Add symbols")
    
    def _check_common_password(self, password):
        if password.lower() in self.COMMON_PASSWORDS:
            self.results['common_password_check'] = False
            self.results['issues'].append("Is a common weak password")
            self.results['recommendations'].append("Use unique password")
            self.score -= 10
        else:
            self.results['common_password_check'] = True
            self.score += 5
    
    def _check_repeated_chars(self, password):
        repeated = re.search(r'(.)\1{2,}', password)
        if repeated:
            self.results['repeated_chars_check'] = False
            self.results['issues'].append(f"Repeated chars: {repeated.group()}")
            self.results['recommendations'].append("Avoid 3+ repeated chars")
            self.score -= 5
        else:
            self.results['repeated_chars_check'] = True
            self.score += 5
    
    def _check_dictionary_words(self, password):
        password_lower = password.lower()
        found = [w for w in self.DICTIONARY_WORDS if w in password_lower]
        if found:
            self.results['dictionary_word_check'] = False
            self.results['issues'].append(f"Dictionary words: {', '.join(found)}")
            self.results['recommendations'].append("Avoid common words")
            self.score -= 10
        else:
            self.results['dictionary_word_check'] = True
            self.score += 5
    
    def _calculate_score(self):
        self.score = max(0, min(100, self.score))
    
    def _determine_rating(self):
        if self.score >= 90:
            self.rating = "VERY STRONG"
        elif self.score >= 75:
            self.rating = "STRONG"
        elif self.score >= 50:
            self.rating = "MODERATE"
        elif self.score >= 30:
            self.rating = "WEAK"
        else:
            self.rating = "VERY WEAK"
    
    def generate_pdf_report(self, filename="password_report.pdf"):
        c = canvas.Canvas(filename)
        c.setFont("Helvetica-Bold", 24)
        c.drawString(50, 750, "PASSWORD STRENGTH REPORT")
        c.setFont("Helvetica", 12)
        c.drawString(50, 720, f"Password: {self.results['password']}")
        c.drawString(50, 705, f"Score: {self.results['final_score']}/100")
        c.drawString(50, 690, f"Rating: {self.rating}")
        y = 660
        c.drawString(50, y, "Issues:")
        y -= 15
        for i in self.results['issues']:
            c.drawString(50, y, i)
            y -= 12
        c.save()
        return filename
    
    def export_csv(self, filename="password_log.csv"):
        with open(filename, 'w', newline='', encoding='utf-8') as f:
            w = csv.writer(f)
            w.writerow(['Timestamp','Password','Score','Rating','Length','Uppercase','Lowercase','Number','Symbol','NotCommon','NoRepeat','NoDict','Issues'])
            w.writerow([
                self.results['timestamp'],
                self.results['password'],
                self.results['final_score'],
                self.results['rating'],
                self.results['length_check'],
                self.results['uppercase_check'],
                self.results['lowercase_check'],
                self.results['number_check'],
                self.results['symbol_check'],
                self.results['common_password_check'],
                self.results['repeated_chars_check'],
                self.results['dictionary_word_check'],
                '; '.join(self.results['issues'])
            ])
        return filename


def main():
    checker = PasswordStrengthChecker()
    print("=" * 60)
    print("OWASP PASSWORD CHECKER FOR LAW ENFORCEMENT")
    print("=" * 60)
    
    while True:
        pwd = input("\nEnter password (or quit): ")
        if pwd.lower() == 'quit':
            print("Done! Reports saved.")
            break
        if not pwd:
            print("Empty password!")
            continue
        
        r = checker.check_password(pwd)
        print(f"\n{'='*60}")
        print(f"PASSWORD: {r['password']}")
        print(f"SCORE: {r['final_score']}/100")
        print(f"RATING: {r['rating']}")
        print(f"{'='*60}")
        
        if r['issues']:
            print("\nISSUES:")
            for i in r['issues']: print(f"  {i}")
        
        if r['recommendations']:
            print("\nRECOMMENDATIONS:")
            for rec in r['recommendations']: print(f"  {rec}")
        
        print("\nOWASP CHECK:")
        print(f"  Length: {'PASS' if r['length_check'] else 'FAIL'}")
        print(f"  Uppercase: {'PASS' if r['uppercase_check'] else 'FAIL'}")
        print(f"  Lowercase: {'PASS' if r['lowercase_check'] else 'FAIL'}")
        print(f"  Number: {'PASS' if r['number_check'] else 'FAIL'}")
        print(f"  Symbol: {'PASS' if r['symbol_check'] else 'FAIL'}")
        print(f"  Not Common: {'PASS' if r['common_password_check'] else 'FAIL'}")
        print(f"  No Repeat: {'PASS' if r['repeated_chars_check'] else 'FAIL'}")
        print(f"  No Dict Word: {'PASS' if r['dictionary_word_check'] else 'FAIL'}")
        
        pdf = checker.generate_pdf_report()
        csv = checker.export_csv()
        print(f"\nPDF: {pdf}")
        print(f"CSV: {csv}")


if __name__ == "__main__":
    main()