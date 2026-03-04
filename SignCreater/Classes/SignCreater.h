//
//  SignCreater.h
//  LoginService_Example
//
//  Created by Maccer on 03/02/26.
//  Copyright © 2026 Maccer. All rights reserved.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface SignCreater : NSObject

+ (NSString *)createrSignTypeOneWithSalt:(NSString *)salt WithData:(NSDictionary *)data WithSignParams:(NSDictionary *)signParams;
+ (NSString *)createrSignTypeTwoWithSalt:(NSString *)salt WithData:(NSDictionary *)data WithSignParams:(NSDictionary *)signParams;
+ (NSString *)createrSignTypeThreeWithSalt:(NSString *)salt WithData:(NSDictionary *)data WithSignParams:(NSDictionary *)signParams;
+ (NSString *)createrSignTypeFourWithSalt:(NSString *)salt WithData:(NSDictionary *)data WithSignParams:(NSDictionary *)signParams;


@end

NS_ASSUME_NONNULL_END
