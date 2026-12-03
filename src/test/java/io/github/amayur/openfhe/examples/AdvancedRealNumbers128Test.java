package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static io.github.amayur.openfhe.examples.SimpleRealNumbersTest.assertClose;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import io.github.amayur.openfhe.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/pke/advanced-real-numbers-128.py
public class AdvancedRealNumbers128Test {
    @BeforeEach
    void requires128Bit() {
        assumeTrue(get_native_int() == 128, "This demo only runs for 128-bit CKKS.\n"
                + "If you want to test it please reinstall the OpenFHE C++ with the flag -DNATIVE_SIZE=128, then rebuild openfhe-java.");
    }

    static CryptoContext context(int depth, ScalingTechnique scalTech) {
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(depth);
        parameters.SetScalingModSize(89);
        parameters.SetBatchSize(8);
        if (scalTech != null) parameters.SetScalingTechnique(scalTech);
        CryptoContext cc = GenCryptoContext(parameters);
        System.out.println("CKKS scheme is using ring dimension " + cc.GetRingDimension() + "\n");
        cc.Enable(PKESchemeFeature.PKE);
        cc.Enable(PKESchemeFeature.KEYSWITCH);
        cc.Enable(PKESchemeFeature.LEVELEDSHE);
        return cc;
    }

    @Test
    public void automaticRescaleDemo() {
        System.out.println("\n\n\n ===== FixedAutoDemo =============\n");
        CryptoContext cc = context(6, ScalingTechnique.FIXEDAUTO);
        KeyPair keys = cc.KeyGen();
        cc.EvalMultKeyGen(keys.secretKey());

        double[] x = {1.0, 1.01, 1.02, 1.03, 1.04, 1.05, 1.06, 1.07};
        Plaintext ptxt = cc.MakeCKKSPackedPlaintext(x);
        System.out.println("Input x: " + ptxt);
        Ciphertext c = cc.Encrypt(keys.publicKey(), ptxt);

        Ciphertext c2 = cc.EvalMult(c, c);                            // x^2
        Ciphertext c4 = cc.EvalMult(c2, c2);                          // x^4
        Ciphertext c8 = cc.EvalMult(c4, c4);                          // x^8
        Ciphertext c16 = cc.EvalMult(c8, c8);                         // x^16
        Ciphertext c9 = cc.EvalMult(c8, c);                           // x^9
        Ciphertext c18 = cc.EvalMult(c16, c2);                        // x^18
        Ciphertext c_res1 = cc.EvalAdd(cc.EvalAdd(c18, c9), 1.0);     // Final result 1
        Ciphertext c_res2 = cc.EvalSub(cc.EvalAdd(c18, c9), 1.0);     // Final result 2
        Ciphertext c_res3 = cc.EvalMult(cc.EvalAdd(c18, c9), 0.5);    // Final result 3

        Plaintext result1 = cc.Decrypt(c_res1, keys.secretKey());
        result1.SetLength(8);
        System.out.println("x^18 + x^9 + 1 = " + result1);
        Plaintext result2 = cc.Decrypt(c_res2, keys.secretKey());
        result2.SetLength(8);
        System.out.println("x^18 + x^9 - 1 = " + result2);
        Plaintext result3 = cc.Decrypt(c_res3, keys.secretKey());
        result3.SetLength(8);
        System.out.println("0.5 * (x^18 + x^9) = " + result3);

        double[] e1 = new double[8], e2 = new double[8], e3 = new double[8];
        for (int i = 0; i < 8; i++) {
            double p = Math.pow(x[i], 18) + Math.pow(x[i], 9);
            e1[i] = p + 1;
            e2[i] = p - 1;
            e3[i] = 0.5 * p;
        }
        assertClose(e1, result1.GetRealPackedValue(), 1e-6);
        assertClose(e2, result2.GetRealPackedValue(), 1e-6);
        assertClose(e3, result3.GetRealPackedValue(), 1e-6);
    }

    @Test
    public void manualRescaleDemo() {
        System.out.println("\n\n\n ===== FixedManualDemo =============\n");
        CryptoContext cc = context(5, null);
        KeyPair keys = cc.KeyGen();
        cc.EvalMultKeyGen(keys.secretKey());

        double[] x = {1.0, 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7};
        Plaintext ptxt = cc.MakeCKKSPackedPlaintext(x);
        System.out.println("Input x: " + ptxt);
        Ciphertext c = cc.Encrypt(keys.publicKey(), ptxt);

        Ciphertext c2_depth2 = cc.EvalMult(c, c);
        Ciphertext c2_depth1 = cc.Rescale(c2_depth2);
        Ciphertext c4_depth2 = cc.EvalMult(c2_depth1, c2_depth1);
        Ciphertext c4_depth1 = cc.Rescale(c4_depth2);
        Ciphertext c8_depth2 = cc.EvalMult(c4_depth1, c4_depth1);
        Ciphertext c8_depth1 = cc.Rescale(c8_depth2);
        Ciphertext c16_depth2 = cc.EvalMult(c8_depth1, c8_depth1);
        Ciphertext c16_depth1 = cc.Rescale(c16_depth2);
        Ciphertext c9_depth2 = cc.EvalMult(c8_depth1, c);
        Ciphertext c18_depth2 = cc.EvalMult(c16_depth1, c2_depth1);
        Ciphertext c_res_depth2 = cc.EvalAdd(cc.EvalAdd(c18_depth2, c9_depth2), 1.0);
        Ciphertext c_res_depth1 = cc.Rescale(c_res_depth2);

        Plaintext result = cc.Decrypt(c_res_depth1, keys.secretKey());
        result.SetLength(8);
        System.out.println("x^18 + x^9 + 1 = " + result);
    }

    static void hybridKeySwitchingDemo(int dnum, int demo) {
        System.out.println("\n\n\n ===== hybrid_key_switching_demo" + demo + " ============= \n");
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(5);
        parameters.SetScalingModSize(89);
        parameters.SetBatchSize(8);
        parameters.SetScalingTechnique(ScalingTechnique.FIXEDAUTO);
        parameters.SetNumLargeDigits(dnum);
        CryptoContext cc = GenCryptoContext(parameters);
        System.out.println("CKKS scheme is using ring dimension " + cc.GetRingDimension() + "\n");
        System.out.println("- Using HYBRID key switching with " + dnum + " digits\n");
        cc.Enable(PKESchemeFeature.PKE);
        cc.Enable(PKESchemeFeature.KEYSWITCH);
        cc.Enable(PKESchemeFeature.LEVELEDSHE);

        KeyPair keys = cc.KeyGen();
        cc.EvalRotateKeyGen(keys.secretKey(), new int[] {1, -2});

        double[] x = {1.0, 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7};
        Plaintext ptxt = cc.MakeCKKSPackedPlaintext(x);
        System.out.println("Input x: " + ptxt);
        Ciphertext c = cc.Encrypt(keys.publicKey(), ptxt);

        long t = System.nanoTime();
        Ciphertext c_rot1 = cc.EvalRotate(c, 1);
        Ciphertext c_rot2 = cc.EvalRotate(c_rot1, -2);
        double time = (System.nanoTime() - t) / 1e6;

        Plaintext result = cc.Decrypt(c_rot2, keys.secretKey());
        result.SetLength(8);
        System.out.println("x rotate by -1 = " + result);
        System.out.println(" - 2 rotations with HYBRID (" + dnum + " digits) took " + time + " ms");
    }

    @Test
    public void hybridKeySwitchingDemos() {
        hybridKeySwitchingDemo(2, 1);
        hybridKeySwitchingDemo(3, 2);
    }

    static void fastRotationDemo(boolean bv) {
        System.out.println("\n\n\n ===== fast_rotation_demo" + (bv ? 2 : 1) + " =============\n");
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(1);
        parameters.SetScalingModSize(89);
        parameters.SetBatchSize(8);
        if (bv) {
            parameters.SetScalingTechnique(ScalingTechnique.FIXEDAUTO);
            parameters.SetKeySwitchTechnique(KeySwitchTechnique.BV);
            int digit_size = 10;
            int first_mod_size = 100;
            parameters.SetFirstModSize(first_mod_size);
            parameters.SetDigitSize(digit_size);
        }
        CryptoContext cc = GenCryptoContext(parameters);
        int N = cc.GetRingDimension();
        System.out.println("CKKS scheme is using ring dimension " + N + "\n");
        cc.Enable(PKESchemeFeature.PKE);
        cc.Enable(PKESchemeFeature.KEYSWITCH);
        cc.Enable(PKESchemeFeature.LEVELEDSHE);

        KeyPair keys = cc.KeyGen();
        cc.EvalRotateKeyGen(keys.secretKey(), new int[] {1, 2, 3, 4, 5, 6, 7});

        double[] x = {0, 0, 0, 0, 0, 0, 0, 1};
        Plaintext ptxt = cc.MakeCKKSPackedPlaintext(x);
        System.out.println("Input x: " + ptxt);
        Ciphertext c = cc.Encrypt(keys.publicKey(), ptxt);

        long t = System.nanoTime();
        Ciphertext c_res_no_hoist = c;
        for (int i = 1; i <= 7; i++) c_res_no_hoist = c_res_no_hoist.add(cc.EvalRotate(c, i));
        double time_no_hoisting = (System.nanoTime() - t) / 1e6;

        int M = 2 * N;
        t = System.nanoTime();
        Ciphertext c_precomp = cc.EvalFastRotationPrecompute(c);
        Ciphertext c_res_hoist = c;
        for (int i = 1; i <= 7; i++) c_res_hoist = c_res_hoist.add(cc.EvalFastRotation(c, i, M, c_precomp));
        double time_hoisting = (System.nanoTime() - t) / 1e6;

        Plaintext result = cc.Decrypt(c_res_no_hoist, keys.secretKey());
        result.SetLength(8);
        System.out.println("Result without hoisting: " + result);
        System.out.println(" - 7 rotations without hoisting took " + time_no_hoisting + " ms");

        result = cc.Decrypt(c_res_hoist, keys.secretKey());
        result.SetLength(8);
        System.out.println("Result with hoisting: " + result);
        System.out.println(" - 7 rotations with hoisting took " + time_hoisting + " ms");
    }

    @Test
    public void fastRotationDemos() {
        fastRotationDemo(false);
        fastRotationDemo(true);
    }
}
