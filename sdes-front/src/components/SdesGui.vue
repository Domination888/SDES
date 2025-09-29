<template>
  <div class="sdes-gui">
    <h2>S-DES GUI (8-bit block, 10-bit key)</h2>

    <div>
      <label>密钥 (10-bit)：</label>
      <input v-model="key" placeholder="例如：1010000010" />
    </div>

    <hr/>

    <div>
      <h3>单字节测试</h3>
      <label>明文 (数字 0-255 或 二进制8位)：</label>
      <input v-model="plainByte" placeholder="65 或 01000001"/>
      <button @click="encryptByte">加密</button>
      <button @click="decryptByte">解密</button>
      <div v-if="byteResult">
        <p>结果： {{ byteResult }}</p>
      </div>
    </div>

    <hr/>

    <div>
      <h3>ASCII 字符串加/解密</h3>
      <label>明文字符串：</label><input v-model="plainText" placeholder="Hello"/>
      <button @click="encryptAscii">加密 (ASCII)</button>
      <div v-if="cipherBase64">
        <p>密文（Base64）： {{ cipherBase64 }}</p>
        <p>密文二进制串： <textarea :value="cipherBits" rows="3" cols="60" readonly></textarea></p>
        <button @click="decryptAscii">解密回文本</button>
      </div>
      <div v-if="decryptedText">
        <p>解密结果： {{ decryptedText }}</p>
      </div>
    </div>

    <hr/>

    <div>
      <h3>暴力破解（示例：传入一对明/密字节）</h3>
      <label>Plain (0-255)：</label><input v-model.number="bfPlain" />
      <label>Cipher (0-255)：</label><input v-model.number="bfCipher" />
      <label>线程数：</label><input v-model.number="bfThreads" />
      <button @click="doBruteForce">开始暴力破解</button>
      <div v-if="bfResult">
        <p>耗时 (ms)： {{ bfResult.durationMillis }}</p>
        <p>尝试次数： {{ bfResult.attempts }}</p>
        <p>匹配到的密钥： <span v-for="k in bfResult.foundKeys" :key="k">{{k}} </span></p>
      </div>
    </div>
  </div>
</template>

<script>
export default {
  data() {
    return {
      key: "1010000010",
      plainByte: "65",
      byteResult: null,
      plainText: "Hello",
      cipherBase64: null,
      cipherBits: null,
      decryptedText: null,
      bfPlain: 65,
      bfCipher: 0,
      bfThreads: 4,
      bfResult: null
    };
  },
  methods: {
    async encryptByte() {
      const res = await fetch("/api/sdes/encryptByte", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ plain: this.plainByte, key: this.key })
      });
      const d = await res.json();
      this.byteResult = `cipher=${d.cipherValue} bits=${d.cipherBits}`;
    },
    async decryptByte() {
      const res = await fetch("/api/sdes/decryptByte", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cipher: this.plainByte, key: this.key })
      });
      const d = await res.json();
      this.byteResult = `plain=${d.plainValue} bits=${d.plainBits}`;
    },
    async encryptAscii() {
      const res = await fetch("/api/sdes/encryptAscii", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ plain: this.plainText, key: this.key })
      });
      const d = await res.json();
      this.cipherBase64 = d.cipherBase64;
      this.cipherBits = d.cipherBits;
      this.decryptedText = null;
    },
    async decryptAscii() {
      const res = await fetch("/api/sdes/decryptAscii", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cipherBase64: this.cipherBase64, key: this.key })
      });
      const d = await res.json();
      this.decryptedText = d.plain;
    },
    async doBruteForce() {
      const pairs = [{ plain: this.bfPlain, cipher: this.bfCipher }];
      const res = await fetch("/api/sdes/bruteforce", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pairs: pairs, threads: this.bfThreads })
      });
      const d = await res.json();
      this.bfResult = d;
    }
  }
}
</script>

<style scoped>
.sdes-gui { padding: 12px; font-family: Arial; }
input { margin: 6px; }
textarea { width: 100%; }
</style>