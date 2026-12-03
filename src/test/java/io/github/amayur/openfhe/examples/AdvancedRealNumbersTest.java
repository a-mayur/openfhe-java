package io.github.amayur.openfhe.examples;

import static io.github.amayur.openfhe.OpenFHE.*;
import static io.github.amayur.openfhe.examples.SimpleRealNumbersTest.assertClose;

import io.github.amayur.openfhe.*;
import org.junit.jupiter.api.Test;

// port of openfhe-python examples/pke/advanced-real-numbers.py
public class AdvancedRealNumbersTest {
    static final double[] X = {1.0, 1.01, 1.02, 1.03, 1.04, 1.05, 1.06, 1.07};

    static double[] poly(double[] x) {
        double[] r = new double[x.length];
        for (int i = 0; i < x.length; i++) r[i] = Math.pow(x[i], 18) + Math.pow(x[i], 9) + 1;
        return r;
    }

    static void automatic_rescale_demo(ScalingTechnique scal_tech) {
        if (scal_tech == ScalingTechnique.FLEXIBLEAUTO)
            System.out.println("\n\n\n ===== FlexibleAutoDemo =============\n");
        else
            System.out.println("\n\n\n ===== FixedAutoDemo =============\n");
        int batch_size = 8;
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(5);
        parameters.SetScalingModSize(50);
        parameters.SetScalingTechnique(scal_tech);
        parameters.SetBatchSize(batch_size);
        CryptoContext cc = GenCryptoContext(parameters);
        System.out.println("CKKS scheme is using ring dimension " + cc.GetRingDimension() + "\n");
        cc.Enable(PKESchemeFeature.PKE);
        cc.Enable(PKESchemeFeature.KEYSWITCH);
        cc.Enable(PKESchemeFeature.LEVELEDSHE);

        KeyPair keys = cc.KeyGen();
        cc.EvalMultKeyGen(keys.secretKey());

        Plaintext ptxt = cc.MakeCKKSPackedPlaintext(X);
        System.out.println("Input x: " + ptxt);
        Ciphertext c = cc.Encrypt(keys.publicKey(), ptxt);

        Ciphertext c2 = cc.EvalMult(c, c);                            // x^2
        Ciphertext c4 = cc.EvalMult(c2, c2);                          // x^4
        Ciphertext c8 = cc.EvalMult(c4, c4);                          // x^8
        Ciphertext c16 = cc.EvalMult(c8, c8);                         // x^16
        Ciphertext c9 = cc.EvalMult(c8, c);                           // x^9
        Ciphertext c18 = cc.EvalMult(c16, c2);                        // x^18
        Ciphertext cRes = cc.EvalAdd(cc.EvalAdd(c18, c9), 1.0);       // Final result

        Plaintext result = cc.Decrypt(cRes, keys.secretKey());
        System.out.println("x^18 + x^9 + 1 = " + result);
        result.SetLength(batch_size);
        System.out.println("Result: " + result);
        assertClose(poly(X), result.GetRealPackedValue(), 1e-3);
    }

    static void manual_rescale_demo(ScalingTechnique scal_tech) {
        System.out.println("\n\n\n ===== FixedManualDemo =============\n");
        int batch_size = 8;
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(5);
        parameters.SetScalingModSize(50);
        parameters.SetBatchSize(batch_size);
        CryptoContext cc = GenCryptoContext(parameters);
        System.out.println("CKKS scheme is using ring dimension " + cc.GetRingDimension() + "\n");
        cc.Enable(PKESchemeFeature.PKE);
        cc.Enable(PKESchemeFeature.KEYSWITCH);
        cc.Enable(PKESchemeFeature.LEVELEDSHE);

        KeyPair keys = cc.KeyGen();
        cc.EvalMultKeyGen(keys.secretKey());

        Plaintext ptxt = cc.MakeCKKSPackedPlaintext(X);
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
        Ciphertext cRes_depth2 = cc.EvalAdd(cc.EvalAdd(c18_depth2, c9_depth2), 1.0);
        Ciphertext cRes_depth1 = cc.Rescale(cRes_depth2);

        Plaintext result = cc.Decrypt(cRes_depth1, keys.secretKey());
        result.SetLength(batch_size);
        System.out.println("x^18 + x^9 + 1 = " + result);
        assertClose(poly(X), result.GetRealPackedValue(), 1e-3);
    }

    static void hybrid_key_switching_demo(int dnum) {
        System.out.println("\n\n\n ===== hybrid_key_switching_demo" + (dnum - 1) + " =============\n");
        int batch_size = 8;
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(5);
        parameters.SetScalingModSize(50);
        parameters.SetBatchSize(batch_size);
        if (get_native_int() != 128) parameters.SetScalingTechnique(ScalingTechnique.FLEXIBLEAUTO);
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
        result.SetLength(batch_size);
        System.out.println("x rotate by -1 = " + result);
        System.out.println(" - 2 rotations with HYBRID (" + dnum + " digits) took " + time + " ms");
        assertClose(new double[] {1.7, 1.0, 1.1, 1.2, 1.3, 1.4, 1.5, 1.6}, result.GetRealPackedValue(), 1e-4);
    }

    static void fast_rotation_demo(boolean bv) {
        System.out.println("\n\n\n ===== fast_rotation_demo" + (bv ? 2 : 1) + " =============\n");
        int batch_size = 8;
        CCParamsCKKSRNS parameters = new CCParamsCKKSRNS();
        parameters.SetMultiplicativeDepth(bv ? 1 : 5);
        parameters.SetScalingModSize(50);
        parameters.SetBatchSize(batch_size);
        if (bv) {
            if (get_native_int() != 128) parameters.SetScalingTechnique(ScalingTechnique.FLEXIBLEAUTO);
            parameters.SetKeySwitchTechnique(KeySwitchTechnique.BV);
            parameters.SetFirstModSize(60);
            parameters.SetDigitSize(3);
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
        result.SetLength(batch_size);
        System.out.println("Result without hoisting: " + result);
        System.out.println(" - 7 rotations without hoisting took " + time_no_hoisting + " ms");
        assertClose(new double[] {1, 1, 1, 1, 1, 1, 1, 1}, result.GetRealPackedValue(), 1e-4);

        result = cc.Decrypt(c_res_hoist, keys.secretKey());
        result.SetLength(batch_size);
        System.out.println("Result with hoisting: " + result);
        System.out.println(" - 7 rotations with hoisting took " + time_hoisting + " ms");
        assertClose(new double[] {1, 1, 1, 1, 1, 1, 1, 1}, result.GetRealPackedValue(), 1e-4);
    }

    @Test
    public void automaticRescaleFlexibleAuto() {
        if (get_native_int() != 128) automatic_rescale_demo(ScalingTechnique.FLEXIBLEAUTO);
    }

    @Test
    public void automaticRescaleFixedAuto() {
        automatic_rescale_demo(ScalingTechnique.FIXEDAUTO);
    }

    @Test
    public void manualRescale() {
        manual_rescale_demo(ScalingTechnique.FIXEDMANUAL);
    }

    @Test
    public void hybridKeySwitching() {
        hybrid_key_switching_demo(2);
        hybrid_key_switching_demo(3);
    }

    @Test
    public void fastRotation() {
        fast_rotation_demo(false);
        fast_rotation_demo(true);
    }
}
