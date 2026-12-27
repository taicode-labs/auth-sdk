import { z } from 'zod'
import dayJS from 'dayjs'
import { HmacSHA256, enc } from 'crypto-js'
import jsonStringify from 'json-stable-stringify'

export interface SignPayloadData {
  [key: string]: unknown
}

export interface SignPayload<T extends {} = {}> {
  createdTime: string
  expiredTime?: string
  data: SignPayloadData & T
}

export type ParsedToken<T extends {} = {}> = SignPayload<T> & {
  secretKey: string
}

const SignPayloadSchema = z.object({
  expiredTime: z.string().optional(),
  createdTime: z.string(),
  data: z.record(z.string(), z.any()),
})

/**
 * API Key 的固定前缀。
 *
 * 必须与 account 服务签发 API Key 时使用的前缀保持一致
 * （见 account `modules/user/api-key/service.ts`，格式为 `apikey-{32位随机字符}`）。
 * 各服务（account / observai）在从 Authorization 头分流凭证时也依赖该前缀。
 */
export const API_KEY_PREFIX = 'apikey-'

/**
 * 检查给定的字符串是否是 ApiKey
 */
export function isApiKey(token: string) {
  return token.startsWith(API_KEY_PREFIX)
}

/** 检查 payload 格式，不验证字段的值 */
export function isValidSignPayload(payload: unknown): payload is SignPayload {
  const parseResult = SignPayloadSchema.safeParse(payload)
  return parseResult.success
}

export interface SignSecret {
  secretKey: string
  secretValue: string
}

/**
 * 生成一个 JSON Web Token (JWT)。
 *
 * @param {SignSecret} secret - 用于加密和解密的密钥或私钥。
 * @param {SignPayload} payload - 要包含在 JWT 中的有效负载数据。
 * @returns {string} 返回生成的 JWT 字符串。
 *
 * @throws {Error} 如果生成 token 失败，将抛出错误。
 */
export function signToken(secret: SignSecret, payload: SignPayload): string {
  if (!isValidSignPayload(payload)) throw new Error('invalid payload')

  // Sort the object keys to ensure consistent ordering
  const dataString = jsonStringify(payload)

  // Encode data string to Base64 URL format
  const base64DataString = enc.Base64url.stringify(enc.Utf8.parse(dataString))

  // Create HMAC using SHA-256
  const hmac = HmacSHA256(base64DataString, secret.secretValue)
  const signString = enc.Base64url.stringify(hmac)

  // Return the final token string
  return `${secret.secretKey}:${signString}:${base64DataString}`
}

/**
 * 验证一个 JSON Web Token (JWT) 的有效性，包含签名验证和过期检查。
 *
 * @param {string} token - 要验证的 JWT 字符串。
 * @param {SignSecret} secret - 用于验证的密钥或私钥。
 * @returns {Promise<boolean>} 返回一个 Promise，解析为布尔值，指示 token 是否有效。
 *
 * @throws {Error} 如果验证过程中发生错误，将抛出错误。
 */
export async function verifyToken(token: string, secret: SignSecret): Promise<boolean> {
  if (isApiKey(token)) return false

  const parts = token.split(':')

  if (parts.length !== 3) return false

  const secretKey = parts[0]
  const signString = parts[1]
  const base64DataString = parts[2]

  // Recreate the HMAC for the payload
  const hmac = HmacSHA256(base64DataString, secret.secretValue)
  const recreatedSignString = enc.Base64url.stringify(hmac)

  const tokenInfo = await parseToken(token)

  if (tokenInfo == null) return false
  if (isExpiredSignPayload(tokenInfo)) return false

  return recreatedSignString === signString && secretKey === secret.secretKey
}

/** 解析 token，但是不做除了格式之外的验证和检查 */
export async function parseToken<T extends {} = {}>(token: string): Promise<ParsedToken<T> | null> {
  if (isApiKey(token)) return null

  // Split the token into its components
  const parts = token.split(':')
  if (parts.length !== 3) {
    return null
  }

  const secretKey = parts[0]
  const base64DataString = parts[2]

  // Decode the Base64 URL string to get the original payload
  const decodedDataString = enc.Utf8.stringify(enc.Base64url.parse(base64DataString))

  // Parse the payload back to an object
  try {
    const payload = JSON.parse(decodedDataString)
    return { ...payload, secretKey }
  } catch (error) {
    return null
  }
}

/** token 是否过期 */
export function isExpiredSignPayload(payload: SignPayload): boolean {
  if (payload.expiredTime == null) return false

  return dayJS(payload.expiredTime).isBefore(dayJS())
}

export default {
  isApiKey,
  API_KEY_PREFIX,
  signToken,
  parseToken,
  verifyToken,
  isExpiredSignPayload
}
