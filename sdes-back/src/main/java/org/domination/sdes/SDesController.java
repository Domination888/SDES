package org.domination.sdes;

import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;

import java.util.*;

/**
 * 简单 REST 控制器：支持加密、解密、ASCII 字符串模式、暴力破解等
 */
@RestController
@RequestMapping("/api/sdes")
public class SDesController {

    /** 加密单字节，输入：plain(0-255) 或二进制字符串 "01010101"，key: 10-bit string */
    @PostMapping("/encryptByte")
    public Map<String,Object> encryptByte(@RequestBody Map<String,String> body) {
        String plainStr = body.get("plain");
        String keyStr = body.get("key");
        int plainByte;
        if (plainStr.matches("[01]{8}")) {
            plainByte = Integer.parseInt(plainStr, 2);
        } else {
            plainByte = Integer.parseInt(plainStr);
        }
        int[] keyBits = SDes.keyStringToBits(keyStr);
        int cipher = SDesService.encryptByte(plainByte, keyBits);
        String cipherBits = String.format("%8s", Integer.toBinaryString(cipher)).replace(' ', '0');
        Map<String,Object> r = new HashMap<>();
        r.put("cipherValue", cipher);
        r.put("cipherBits", cipherBits);
        return r;
    }

    @PostMapping("/decryptByte")
    public Map<String,Object> decryptByte(@RequestBody Map<String,String> body) {
        String cipherStr = body.get("cipher");
        String keyStr = body.get("key");
        int cipherByte;
        if (cipherStr.matches("[01]{8}")) cipherByte = Integer.parseInt(cipherStr, 2);
        else cipherByte = Integer.parseInt(cipherStr);
        int[] keyBits = SDes.keyStringToBits(keyStr);
        int plain = SDesService.decryptByte(cipherByte, keyBits);
        String plainBits = String.format("%8s", Integer.toBinaryString(plain)).replace(' ', '0');
        Map<String,Object> r = new HashMap<>();
        r.put("plainValue", plain);
        r.put("plainBits", plainBits);
        return r;
    }

    /** 加密 ASCII 字符串（逐字节），返回 base64 编码的密文字节数组和二进制串 */
    @PostMapping("/encryptAscii")
    public Map<String,String> encryptAscii(@RequestBody Map<String,String> body) {
        String plain = body.get("plain");
        String keyStr = body.get("key");
        int[] keyBits = SDes.keyStringToBits(keyStr);
        byte[] cipherBytes = SDesService.encryptStringAscii(plain, keyBits);
        String bitString = SDesService.bytesToBitString(cipherBytes);
        String base64 = Base64.getEncoder().encodeToString(cipherBytes);
        Map<String,String> r = new HashMap<>();
        r.put("cipherBase64", base64);
        r.put("cipherBits", bitString);
        return r;
    }

    /** 解密 ASCII 模式：输入 base64 密文字节串 + key */
    @PostMapping("/decryptAscii")
    public Map<String,String> decryptAscii(@RequestBody Map<String,String> body) {
        String base64 = body.get("cipherBase64");
        String keyStr = body.get("key");
        int[] keyBits = SDes.keyStringToBits(keyStr);
        byte[] cipherBytes = Base64.getDecoder().decode(base64);
        String plain = SDesService.decryptToAsciiString(cipherBytes, keyBits);
        Map<String,String> r = new HashMap<>();
        r.put("plain", plain);
        return r;
    }

    /** 暴力破解：输入一个或多个明密文对（JSON list），线程数 */
    @PostMapping("/bruteforce")
    public Map<String,Object> bruteForce(@RequestBody Map<String,Object> body) throws Exception {
        // body example:
        // { "pairs": [ {"plain":65,"cipher":23}, {"plain":66,"cipher":200} ], "threads":4 }
        List<Map<String,Object>> pairs = (List<Map<String,Object>>) body.get("pairs");
        int threads = (int) body.getOrDefault("threads", 4);

        List<int[]> pairList = new ArrayList<>();
        for (Map<String,Object> p : pairs) {
            int plain = ((Number)p.get("plain")).intValue();
            int cipher = ((Number)p.get("cipher")).intValue();
            pairList.add(new int[]{plain, cipher});
        }

        SDesService.BruteForceResult res = SDesService.bruteForceSingleBytePairs(pairList, threads);

        Map<String,Object> r = new HashMap<>();
        r.put("foundKeys", res.foundKeys);
        r.put("durationMillis", res.duration.toMillis());
        r.put("attempts", res.attempts);
        return r;
    }
}
