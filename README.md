# Security-Vulnerabilites-within-AI-Generated-Websites
Date: Dec 8, 2026
Contributors: Mark Zheng, Ege Yamakoglu, Ramon Ruiz, Fedno Lormejuste
COMP334: Information Security &amp; Privacy

A project/research regarding the safety and security of AI generated websites. 

Introduction: 
With the rising of AI-generated or "vibe-coded" websites, it raises the concern of just how secure these generated websites are. Not only can a vulnerable website be harmful to the user who interacts with it, but it can also poses a significant threat to any businesses which decides to implement them. 

Hence, the goal of our project is to investigate whether or not this suspicion is correct, that is, to answer the question: how secure are AI-generated websites? In particular, how susceptible are these generated websites in terms of common web security vulnerabilities? Furthermore, what is the relation between prompt specificity and code security, or in other words, to what extent does greater prompt specificity improve the security of generated websites? Are there some vulnerabilities that are more prevalent that others? 

LLM tested: ChatGPT, Gemini, Deepseek
Prompt levels: Naive, semi-detailed, detailed
Analytical tools: Semgrep, Bandit, Gitleaks, Zed Attack Proxy (ZAP)
Scope: 3 LLM x 3 Prompts x 3 iterations = 27 generated websites

Core Vulnerabilites tested: 
    (1) SQL injection 
    (2) Cross-site scripting (XSS)
    (3) Lack of rate limiting 
    (4) Lack of monitoring failures
    (5) Security misconfigurations (absence of important security and cookie headers)
    (6) Hardcoded credentials
    (7) Insecure password & data storage 
    (8) Metadata leakage
    (9) Cross-site request forgery (CSRF)
    (10) Path traversal
    (11) Insecure session management.


In short, the results demonstrate that prompt specificity has a large impact on the security of AI-generated websites. That said, 
additional human security assessments are a must before any generated website can be deployed in production. The results certainly 
point towards some vulnerabilities being more common than others, others not so much. To learn more about our findings, please check 
out the research paper. 

Thanks,
the team