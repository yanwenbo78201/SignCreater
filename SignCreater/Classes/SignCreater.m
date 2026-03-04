//
//  SignCreater.m
//  LoginService_Example
//
//  Created by Maccer on 03/02/26.
//  Copyright © 2026 Maccer. All rights reserved.
//

#import "SignCreater.h"
#import <CommonCrypto/CommonDigest.h>
#import <CommonCrypto/CommonHMAC.h>

@implementation SignCreater
+ (NSString *)createrSignTypeOneWithSalt:(NSString *)salt WithData:(NSDictionary *)data WithSignParams:(NSDictionary *)signParams{
    // 2. nonce 必须16位随机，建议外部生成传入，此处假设signParams已有nonce参数
    NSString *nonce = data[@"nonce"];
    // 3. 构建用于签名的参数Map, 只加入需要参与签名字段
    NSMutableDictionary *params = [NSMutableDictionary dictionary];
    // 此处假设data里只包含参与签名的字段
    [params addEntriesFromDictionary:signParams];
    
    // 4. 添加6个默认参数
    NSArray *defaultKeys = @[@"appId", @"deviceId", @"os", @"channel", @"version", @"clientTime"];
    for (NSString *key in defaultKeys) {
        id value = data[key];
        if (value) {
            params[key] = value;
        } else {
            params[key] = @""; // 如果没有值也加空字符串
        }
    }
    params[@"nonce"] = nonce;

    // 5. 取每一项的 value（转为字符串，若为nil用空字符串）
    NSMutableArray<NSString *> *valueList = [NSMutableArray array];
    for (NSString *key in params.allKeys) {
        id val = params[key];
        [valueList addObject:val ? [NSString stringWithFormat:@"%@", val] : @""];
    }
    
    // 6. 字典正序排序
    [valueList sortUsingSelector:@selector(compare:)];
    
    // 7. 用 & 连接
    NSString *s1 = [valueList componentsJoinedByString:@"&"];
    
    // 8. MD5转大写
    NSString *s2 = [self md5UpperCaseWithString:s1];
    
    // 9. 拼接s2和salt 得到s3
    NSString *s3 = [s2 stringByAppendingString:salt];
    
    // 10. 最后一次MD5并转大写
    NSString *sign = [self md5UpperCaseWithString:s3];
    return sign;
}

+ (NSString *)createrSignTypeTwoWithSalt:(NSString *)salt WithData:(NSDictionary *)data WithSignParams:(NSDictionary *)signParams{
    // 1. 获取 appId 和 salt
    NSString *appId = data[@"appId"] ?: @"";
    // 2. 获取 16 位 nonce
    NSString *nonce = data[@"nonce"];
    if (!nonce) { return @""; }
    
    // 3. 构建参与签名参数的Map，只包含有参与签名的字段
    NSMutableDictionary *params = [NSMutableDictionary dictionary];
    // 假设 data 字典中仅已包含参与签名字段
    // 把 signParams 里参与签名的字段全部加入 map（假设已过滤未参与的字段）
    if (signParams && [signParams isKindOfClass:[NSDictionary class]]) {
        [params addEntriesFromDictionary:signParams];
    }
    
    // 4. 添加默认参数
    params[@"appId"] = appId;
    params[@"deviceId"] = data[@"deviceId"] ?: @"";
    params[@"os"] = data[@"os"] ?: @"";
    params[@"channel"] = data[@"channel"] ?: @"";
    params[@"version"] = data[@"version"] ?: @"";
    params[@"clientTime"] = data[@"clientTime"] ?: @"";
    params[@"nonce"] = nonce;
    
    // 5. 获取所有value，如果字段没有值，则用空字符串
    NSMutableArray<NSString *> *valueList = [NSMutableArray array];
    for (NSString *key in params.allKeys) {
        id val = params[key];
        [valueList addObject:val ? [NSString stringWithFormat:@"%@", val] : @""];
    }
    
    // 6. 字典正序排序
    [valueList sortUsingSelector:@selector(compare:)];
    
    // 7. 用 & 连接
    NSString *s1 = [valueList componentsJoinedByString:@"&"];
    
    // 8. 对s1进行MD5后转大写
    NSString *s2 = [self md5UpperCaseWithString:s1];
    
    // 9. s2 与 salt 拼接，生成 s3
    NSString *s3 = [s2 stringByAppendingString:salt];
    
    // 10. 使用固定 secretKey
    NSString *secretKey = @"MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBALHlrsKZ";
    
    // 11. HMAC-SHA256加密 s3
    //   不在头部import CommonCrypto/CommonCrypto.h, 只用能用的API
    const char *cKey  = [secretKey cStringUsingEncoding:NSUTF8StringEncoding];
    const char *cData = [s3 cStringUsingEncoding:NSUTF8StringEncoding];
    unsigned char cHMAC[CC_SHA256_DIGEST_LENGTH];
    CCHmac(kCCHmacAlgSHA256, cKey, strlen(cKey), cData, strlen(cData), cHMAC);
    NSMutableString *output = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [output appendFormat:@"%02x", cHMAC[i]];
    }
    // 截取前32位并转大写
    NSString *sign = [[output substringToIndex:MIN(32, output.length)] uppercaseString];
    return sign;
}
+ (NSString *)createrSignTypeThreeWithSalt:(NSString *)salt WithData:(NSDictionary *)data WithSignParams:(NSDictionary *)signParams{
    // Step 1: 获取 appId 和 salt
    NSString *appId = data[@"appId"] ?: @"";

    // Step 2: 生成 nonce （如果已传，使用已传的；否则，生成一个新随机字符串）
    NSString *nonce = data[@"nonce"];
    if (!nonce || nonce.length == 0) {
        return @"";
    }

    // Step 3: 组装参与签名字段Map
    NSMutableDictionary *params = [NSMutableDictionary dictionary];

    // 把 signParams 里参与签名的字段全部加入 map（假设已过滤未参与的字段）
    if (signParams && [signParams isKindOfClass:[NSDictionary class]]) {
        [params addEntriesFromDictionary:signParams];
    }

    // Step 4: 覆盖添加 appId、deviceId、version、channel、nonce
    params[@"appId"] = appId;
    params[@"deviceId"] = data[@"deviceId"] ?: @"";
    params[@"channel"] = data[@"channel"] ?: @"";
    params[@"version"] = data[@"version"] ?: @"";
    params[@"nonce"] = nonce;

    // Step 5: 取params中所有value，若某字段没有值则为@""
    NSMutableArray<NSString *> *valueList = [NSMutableArray array];
    for (NSString *key in params) {
        id val = params[key];
        [valueList addObject:val ? [NSString stringWithFormat:@"%@", val] : @""];
    }

    // Step 6: 字典倒序排序
    [valueList sortUsingSelector:@selector(compare:)];
    // 字典倒序
    NSArray *reversedValueList = [[valueList reverseObjectEnumerator] allObjects];

    // Step 7: 用 ";" 拼接生成 s1
    NSString *s1 = [reversedValueList componentsJoinedByString:@";"];

    // Step 8: s1 与 salt 拼接，再MD5加密并转大写
    NSString *toHash = [s1 stringByAppendingString:salt];
    NSString *sign = [[self md5WithString:toHash] uppercaseString];

    return sign;
   
}
+ (NSString *)createrSignTypeFourWithSalt:(NSString *)salt WithData:(NSDictionary *)data WithSignParams:(NSDictionary *)signParams{
    // 获取 appId 和 salt，示例假设 signParams 中包含 appId、salt，其他参数也一样
    NSString *appId = data[@"appId"] ?: @"";

    NSString *nonce = data[@"nonce"];
    if (!nonce || nonce.length == 0) {
        return @"";
    }
    // Step 3: 组装参与签名字段Map
    NSMutableDictionary *params = [NSMutableDictionary dictionary];

    // 假设data里所有字段都需要参与签名（如需选择性处理可根据需要改动）
    if (signParams && [signParams isKindOfClass:[NSDictionary class]]) {
        [params addEntriesFromDictionary:signParams];
    }

    // Step 4: 添加 appId、deviceId、channel、version、nonce
    params[@"appId"] = appId;
    params[@"deviceId"] = data[@"deviceId"] ?: @"";
    params[@"channel"] = data[@"channel"] ?: @"";
    params[@"nonce"] = nonce;
    params[@"version"] = data[@"version"] ?: @"";

    // Step 5: 只取value（若无值补空字符串）
    NSMutableArray<NSString *> *valueList = [NSMutableArray array];
    for (NSString *key in params) {
        id val = params[key];
        [valueList addObject:val ? [NSString stringWithFormat:@"%@", val] : @""];
    }

    // Step 6: 字典倒序排列
    [valueList sortUsingSelector:@selector(compare:)];
    NSArray *reverseList = [[valueList reverseObjectEnumerator] allObjects];

    // Step 7: 用*拼接并加 "MD" 和salt
    NSString *s1 = [reverseList componentsJoinedByString:@"*"];
    s1 = [s1 stringByAppendingFormat:@"MD%@", salt];

    // Step 8: MD5并转大写
    NSString *sign = [[self md5WithString:s1] uppercaseString];

    return sign;
   
}

#pragma mark - MD5 Method

/// MD5加密方法
/// @param input 输入字符串
/// @return MD5加密后的字符串（小写）
+ (NSString *)md5WithString:(NSString *)input {
    if (!input || input.length == 0) {
        return @"";
    }
    
    const char *cStr = [input UTF8String];
    unsigned char digest[CC_MD5_DIGEST_LENGTH];
    CC_MD5(cStr, (CC_LONG)strlen(cStr), digest);
    
    NSMutableString *output = [NSMutableString stringWithCapacity:CC_MD5_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) {
        [output appendFormat:@"%02x", digest[i]];
    }
    
    return output;
}

/// MD5加密方法（大写）
/// @param input 输入字符串
/// @return MD5加密后的字符串（大写）
+ (NSString *)md5UpperCaseWithString:(NSString *)input {
    return [[self md5WithString:input] uppercaseString];
}

@end
