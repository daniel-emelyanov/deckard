       Cloud Monitoring Engineer | Home Assignment

       Overview

    This assignment includes two parts:

       1.​ Implement an Email Phishing Detector.
       2.​ Deploy your application on AWS Resources.



       Assignment 1: Implement an Email Phishing Detector

       Objective

    Create a script that scans email content for common phishing indicators and alerts the user to
    potential phishing attempts.


       Requirements

       1. Input

    The script should accept a text file containing email content.


       2. Indicators

    Detect indicators such as:

       ●​ Suspicious links, for example URLs with uncommon domains or IP addresses.
       ●​ Spoofed sender addresses that look similar to legitimate ones.
       ●​ Suspicious Wording
       ●​ Risk Scoring
       ●​ Attachment Analysis
       ●​ History Of Actions


       3. Output




1
    The script should print a summary indicating whether the email is likely a phishing attempt and
    list the detected indicators.

    Implement a simple UI to upload email content and display the results.


    Bonus

        ●​ Implement a Gmail add-on that allows emails to be scanned directly from the inbox.



    Assignment 2: AWS Application & Infrastructure

    Objective

    Deploy your phishing detector as a web application on AWS and demonstrate that it is highly
    available and observable.

    The application should include a simple frontend and backend, run on two EC2 instances,
    and be exposed through an Application Load Balancer.

    The application should also use Amazon RDS to store and retrieve data.

    Consider the following aspects: Availability, Permissions, Security and Reliability as you’ll be tested
    regarding them..

    Our goal is to understand how you design, deploy, monitor, and troubleshoot an AWS
    environment.


        Requirements

        1. Infrastructure

    Use Terraform to create the environment, try to use the free many AWS features that are
    offered, instead of self implementation.

    During the demo, the infrastructure should be deployed using Terraform.

    ***RDS may be created in advance because provisioning can take longer.




2
       1.1 Monitoring

    After the environment is deployed, show how you monitor it.

    We expect you to demonstrate how you can understand:

       ●​ Whether the EC2 instances are healthy.
       ●​ How much CPU or system resources they are consuming.
       ●​ How many requests are reaching the Load Balancer.
       ●​ Whether requests are succeeding or failing.
       ●​ Where application logs can be viewed.


    Bonus
       ●​ Consider performance issues
       ●​ Implement a usage of AWS Elasticache



    General Requirements

       ●​ Create a new AWS account, AWS will grant you a budget of $100. This task should
           not exceed this budget at all. The company will not be held liable for any additional
           cost beyond that.
       ●​ You should not need a credit card. Do not add one or upgrade to a Paid plan.
       ●​ Please note that a perfect and sophisticated project isn’t supposed to be even close to
           that limit.​




3
    You’ll be sent a verification code.​
    Then some personal information (no credit card)​




    ​
    Then your environment will be up​




    ​




4
           ​




        ●​ Suggestions:
               ○​ Use small and inexpensive instance types.
               ○​ During your work, remember to terminate resources so you won’t incur costs
        ●​ Do not commit AWS credentials or secrets to Git.
        ●​ Run terraform destroy and verify that the resources were removed.

    Submit the source code, Terraform configuration, documentation, and any relevant
    screenshots in a private GitHub repository.

    In the follow-up interview, you will walk us through your implementation and explain the
    decisions you made.​
    ​




5
