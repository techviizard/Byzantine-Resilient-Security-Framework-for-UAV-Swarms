# Byzantine-Resilient-Security-Framework-for-UAV-Swarms
[UAV 1]   [UAV 2]   [UAV 3 (can turn malicious)]
   |          |          |
   1. Read sensor value (real or simulated)
   2. Build packet: ID + counter + payload
   3. Encrypt with AES-GCM, attach auth tag
   4. Send over wireless link
   \__________|__________/
              |
        [GROUND STATION (PC)]
   5. Check Node ID is known
   6. Verify auth tag        -> fail: drop packet, log "tamper"
   7. Check counter is new   -> fail: drop packet, log "replay"
   8. Decrypt payload
   9. Wait for the round window; missing node = "silent"
  10. Compute the median of the received values
  11. Deviation of each node from the median
  12. Update trust scores:
        large deviation -> trust drops
        normal behaviour -> trust recovers slowly
  13. Trust below threshold -> mark node "suspect/malicious", reduce or remove its weight
  14. Consensus = trust-weighted median of the remaining values
  15. Write the log row
              |
   [DASHBOARD (Diksha)]
   16. Show node status, trust scores, consensus value
   17. Raise an alert if a malicious node is detected
