package io.github.amayur.openfhe;

import static io.github.amayur.openfhe.OpenFHE.*;
import static io.github.amayur.openfhe.examples.SimpleRealNumbersTest.assertClose;
import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

// in-memory (byte[]) serialization round trip
public class SerializationTest {
    @ParameterizedTest
    @EnumSource(SerType.class)
    public void inMemory(SerType serType) {
        // key stores are global, other tests' keys would end up in the output
        ClearEvalMultKeys();
        CryptoContext.ClearEvalAutomorphismKeys();
        ReleaseAllContexts();
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(2);
        parameters.SetScalingModSize(50);
        parameters.SetBatchSize(8);
        CryptoContext cc = GenCryptoContext(parameters);
        cc.Enable(PKE);
        cc.Enable(KEYSWITCH);
        cc.Enable(LEVELEDSHE);
        KeyPair kp = cc.KeyGen();
        cc.EvalMultKeyGen(kp.secretKey());
        cc.EvalRotateKeyGen(kp.secretKey(), new int[] {1});
        Ciphertext ct = cc.Encrypt(kp.publicKey(), cc.MakeCKKSPackedPlaintext(new double[] {1, 2, 3, 4}));

        byte[] ccBytes = Serialize(cc, serType);
        byte[] pkBytes = Serialize(kp.publicKey(), serType);
        byte[] skBytes = Serialize(kp.secretKey(), serType);
        byte[] ctBytes = Serialize(ct, serType);
        String keyTag = kp.secretKey().GetKeyTag();
        byte[] multKeys = SerializeEvalMultKeyString(serType, keyTag);
        byte[] rotKeys = SerializeEvalAutomorphismKeyString(serType, keyTag);
        List<EvalKey> multKeyVector = CryptoContext.GetEvalMultKeyVector(kp.secretKey().GetKeyTag());
        byte[] multVecBytes = Serialize(multKeyVector, BINARY);
        System.out.printf("%s sizes: cc=%d pk=%d sk=%d ct=%d multKeys=%d rotKeys=%d%n", serType, ccBytes.length,
                pkBytes.length, skBytes.length, ctBytes.length, multKeys.length, rotKeys.length);
        if (serType == JSON) assertTrue(new String(ctBytes, StandardCharsets.UTF_8).startsWith("{"));

        ClearEvalMultKeys();
        CryptoContext.ClearEvalAutomorphismKeys();
        ReleaseAllContexts();

        CryptoContext cc2 = DeserializeCryptoContextString(ccBytes, serType);
        PrivateKey sk2 = DeserializePrivateKeyString(skBytes, serType);
        DeserializePublicKeyString(pkBytes, serType);
        DeserializeEvalMultKeyString(multKeys, serType);
        DeserializeEvalAutomorphismKeyString(rotKeys, serType);
        assertEquals(1, DeserializeEvalKeyMapVectorString(multVecBytes, BINARY).size());
        Ciphertext ct2 = DeserializeCiphertextString(ctBytes, serType);

        Ciphertext r = cc2.EvalRotate(cc2.EvalMult(ct2, ct2), 1);
        Plaintext pt = cc2.Decrypt(sk2, r);
        pt.SetLength(3);
        assertClose(new double[] {4, 9, 16}, pt.GetRealPackedValue(), 1e-5);
    }
}
